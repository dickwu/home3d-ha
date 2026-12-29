"""Authenticated tunnel boundary for Home Assistant automation operations."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from collections import deque
from typing import TYPE_CHECKING, Any

from .automation_helpers import capabilities, mask_result, requires_approval
from .const import CHALLENGE_TTL, COMMAND_MAX_TTL
from .policy import ADMIN_ROLES, Session
from .signing import SignatureError, b64u, verify_approval

if TYPE_CHECKING:
    from .engine import Home3DEngine

MAX_CONFIG = 256 * 1024
MAX_DEPTH = 20
WRITES_PER_MINUTE = 60
_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_ENTITY = re.compile(r"[a-z0-9_]+\.[a-z0-9_]+")
_HASH = re.compile(r"[A-Fa-f0-9]{64}|[A-Za-z0-9_-]{43}")
_KINDS = ("automation", "script", "scene")
_READS = {
    "capabilities": set(),
    **{f"{kind}.list": set() for kind in _KINDS},
    **{f"{kind}.get": {"id"} for kind in _KINDS},
    "trace.list": {"id"},
    "trace.get": {"id", "run_id"},
    "blueprint.list": set(),
    "related": {"entity_id"},
    "device-automations": {"device_id"},
    "validate": {"config"},
}
_WRITES = {
    "automation.enable", "automation.disable",
    *(f"{kind}.{op}" for kind in _KINDS for op in ("save", "delete", "run")),
}
_FIELDS = {
    "link_id", "tunnel_epoch", "policy_epoch", "actor", "device_id", "command_id",
    "op", "target", "base_hash", "payload_json", "payload_hash", "expires_at",
}


def valid_id(value: Any) -> bool:
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def _check_depth(value: Any, depth: int = 1) -> None:
    if isinstance(value, (dict, list)):
        if depth > MAX_DEPTH:
            raise SignatureError("bad_request")
        for child in value.values() if isinstance(value, dict) else value:
            _check_depth(child, depth + 1)


def _check_config(config: Any) -> None:
    if not isinstance(config, dict):
        raise SignatureError("bad_request")
    _check_depth(config)
    try:
        raw = json.dumps(config, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        if len(raw.encode()) > MAX_CONFIG:
            raise SignatureError("bad_request")
    except ValueError as err:
        raise SignatureError("bad_request") from err


def _arguments(op: Any, args: Any) -> None:
    if not isinstance(op, str) or not isinstance(args, dict) or _READS.get(op) != args.keys():
        raise SignatureError("bad_request")
    for key, value in args.items():
        if key == "config":
            _check_config(value)
        elif key == "entity_id":
            if not isinstance(value, str) or len(value) > 128 or not _ENTITY.fullmatch(value):
                raise SignatureError("bad_request")
        elif not valid_id(value):
            raise SignatureError("bad_request")


def _payload(body: dict[str, Any]) -> dict[str, Any]:
    if (
        body.keys() - {"approval"} != _FIELDS
        or not all(valid_id(body[k]) for k in ("actor", "device_id", "command_id", "target"))
        or not isinstance(body["op"], str) or body["op"] not in _WRITES
        or not isinstance(body["base_hash"], str) or not _HASH.fullmatch(body["base_hash"])
        or not isinstance(body["payload_json"], str)
    ):
        raise SignatureError("bad_request")
    try:
        raw = body["payload_json"].encode()
        if len(raw) > MAX_CONFIG or b64u(hashlib.sha256(raw).digest()) != body["payload_hash"]:
            raise SignatureError("bad_request")
        config = json.loads(raw)
    except (ValueError, RecursionError) as err:
        raise SignatureError("bad_request") from err
    _check_config(config)
    if not body["op"].endswith(".save") and config:
        raise SignatureError("bad_request")
    return config


class AutomationBridge:
    """Runs on the tunnel worker. No generic HA operation is exposed."""

    def __init__(self, engine: Home3DEngine) -> None:
        self.engine = engine
        self._lock = asyncio.Lock()
        self._times: deque[float] = deque()
        # command_id -> [expiry, fingerprint, used nonce digest, outcome]. No config or PIN.
        self.results: dict[str, list[Any]] = {}

    def _member(self, actor: str, device: str) -> dict[str, Any]:
        if not self.engine.remote_access:
            raise SignatureError("forbidden")
        return self.engine.store.check_standing(actor, device)

    async def query(self, msg: dict[str, Any]) -> dict[str, Any]:
        if (
            msg.keys() != {"type", "request_id", "member_id", "device_id", "op", "args"}
            or not all(valid_id(msg[k]) for k in ("request_id", "member_id", "device_id"))
        ):
            raise SignatureError("bad_request")
        actor = msg["member_id"]
        member = self._member(actor, msg["device_id"])
        _arguments(msg["op"], msg["args"])
        manager = member["role"] in ADMIN_ROLES
        if msg["op"] == "validate" and not manager:
            raise SignatureError("forbidden")
        if msg["op"] != "capabilities":
            raise SignatureError("unsupported_ha")
        data = await asyncio.to_thread(capabilities, self.engine.hass)
        if self._member(actor, msg["device_id"])["role"] not in ADMIN_ROLES:
            visible = set(self.engine.store.visible(actor))
            names = frozenset(
                info.name for ref, info in self.engine.mirror.catalog.items() if ref not in visible
            )
            return mask_result(data, visible, names)
        return data

    def _authorize(self, body: dict[str, Any]) -> None:
        store = self.engine.store
        if body["link_id"] != store.link_id:
            raise SignatureError("wrong_link")
        if type(body["tunnel_epoch"]) is not int or body["tunnel_epoch"] != self.engine.tunnel.epoch:
            raise SignatureError("stale_epoch")
        now = store.clock.now()
        if type(body["expires_at"]) is not int or body["expires_at"] > now + COMMAND_MAX_TTL:
            raise SignatureError("bad_request")
        if body["expires_at"] <= now:
            raise SignatureError("expired")
        if type(body["policy_epoch"]) is not int or body["policy_epoch"] != store.policy_epoch:
            raise SignatureError("stale_policy")
        if self._member(body["actor"], body["device_id"])["role"] not in ADMIN_ROLES:
            raise SignatureError("forbidden")

    def _approval(self, body: dict[str, Any], now: int) -> str:
        approval = body.get("approval")
        if approval is None:
            raise SignatureError("confirmation_required")
        if (
            not isinstance(approval, dict) or approval.keys() != {"nonce", "expires_at", "sig"}
            or not valid_id(approval["nonce"])
            or type(approval["expires_at"]) is not int or approval["expires_at"] > now + CHALLENGE_TTL
        ):
            raise SignatureError("bad_request")
        store = self.engine.store
        session = Session(body["actor"], body["device_id"], "wan")
        approver = store.check_sensitive_allowed(session)
        nonce_hash = b64u(hashlib.sha256(approval["nonce"].encode()).digest())
        if any(row[2] == nonce_hash for row in self.results.values()):
            raise SignatureError("replayed")
        verify_approval(
            approver["approval_pubkey"],
            {
                "home_id": store.home_id, "link_id": store.link_id, "member_id": body["actor"],
                "device_id": body["device_id"], "command_id": body["command_id"],
                "entity_id": body["target"], "action": body["op"],
                "params": {"base_hash": body["base_hash"], "payload_hash": body["payload_hash"]},
                "nonce": approval["nonce"], "expires_at": approval["expires_at"],
            },
            approval["sig"], now,
        )
        return nonce_hash

    async def execute(self, body: dict[str, Any]) -> str:
        config = _payload(body)
        self._authorize(body)
        command_id = body["command_id"]
        fingerprint = b64u(hashlib.sha256(json.dumps([
            body[k] for k in ("actor", "device_id", "op", "target", "base_hash", "payload_hash")
        ]).encode()).digest())
        async with self._lock:
            self._authorize(body)  # the tunnel, switch or policy may have changed while waiting
            now = self.engine.store.clock.now()
            self.results = {k: v for k, v in self.results.items() if v[0] > now}
            if previous := self.results.get(command_id):
                if previous[1] != fingerprint:
                    raise SignatureError("replayed")
                return previous[3]
            start = time.monotonic()
            while self._times and self._times[0] <= start - 60:
                self._times.popleft()
            if len(self._times) >= WRITES_PER_MINUTE:
                raise SignatureError("rate_limited")
            self._times.append(start)
            nonce_hash = None
            if requires_approval(body["op"], config) or "approval" in body:
                nonce_hash = self._approval(body, now)
            # P0 has no mutation handler. Keep nonce and command ID for the entire retry window.
            outcome = "unsupported_ha"
            self.results[command_id] = [now + COMMAND_MAX_TTL, fingerprint, nonce_hash, outcome]
            self.engine.persist()
            return outcome
