"""Authenticated tunnel boundary for Home Assistant automation operations."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from collections import deque
from typing import TYPE_CHECKING, Any

from homeassistant import const
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.json import json_dumps

from .automation_blueprints import async_import, async_list
from .automation_catalog import CatalogItem, async_catalog, async_related_items
from .automation_editor import (
    MAX_CONFIG,
    async_choices,
    async_preview,
    async_validate,
    check_config,
    check_depth,
)
from .automation_helpers import capabilities, mask_result, requires_approval
from .automation_traces import async_timeline
from .automation_write import async_apply, digest
from .const import CHALLENGE_TTL, COMMAND_MAX_TTL
from .policy import ADMIN_ROLES, Session
from .signing import SignatureError, b64u, verify_approval

if TYPE_CHECKING:
    from .engine import Home3DEngine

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
    "blueprint.substitute": {"config"},
    "related": {"entity_id"},
    "device-automations": {"device_id"},
    "validate": {"config"},
}
_EDITOR = {"validate", "device-automations", "blueprint.list", "blueprint.substitute"}
_WRITES = {
    "blueprint.import",
    "automation.enable", "automation.disable",
    *(f"{kind}.{op}" for kind in _KINDS for op in ("save", "delete", "run")),
}
_FIELDS = {
    "link_id", "tunnel_epoch", "policy_epoch", "actor", "device_id", "command_id",
    "op", "target", "base_hash", "payload_json", "payload_hash", "expires_at",
}


def valid_id(value: Any) -> bool:
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def _arguments(op: Any, args: Any) -> None:
    if not isinstance(op, str) or not isinstance(args, dict):
        raise SignatureError("bad_request")
    if not (
        _READS.get(op) == args.keys()
        or (op == "device-automations" and args.keys() == {"entity_id"})
        or (op == "validate" and args.keys() == {"config", "domain"} and args["domain"] in _KINDS)
    ):
        raise SignatureError("bad_request")
    for key, value in args.items():
        if key == "config":
            check_config(value)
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
    check_config(config)
    if body["op"].endswith(".run") and raw != b"{}":
        raise SignatureError("bad_request")
    if body["op"] == "blueprint.import":
        if (
            config.keys() != {"url"} or body["target"] != "automation"
            or body["base_hash"] != "0" * 64 or "approval" in body
        ):
            raise SignatureError("bad_request")
    elif not body["op"].endswith(".save") and config:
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
        if msg["op"] in _EDITOR and not manager:
            raise SignatureError("forbidden")
        op, args = msg["op"], msg["args"]
        hass = self.engine.hass
        if op == "capabilities":
            data = await asyncio.to_thread(capabilities, hass)
            if self._member(actor, msg["device_id"])["role"] in ADMIN_ROLES:
                return data
            return mask_result(data, set(self.engine.store.visible(actor)))
        if const.__short_version__ not in {"2026.11", "2026.12"}:
            raise SignatureError("unsupported_ha")

        if op in _EDITOR:
            if op == "blueprint.list":
                task = async_list(hass)
            elif op == "blueprint.substitute":
                task = async_preview(hass, args["config"])
            elif op == "validate":
                task = async_validate(hass, args["config"], args.get("domain", "automation"))
            else:
                task = async_choices(hass, args)
            result = await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(task, hass.loop))
            if self._member(actor, msg["device_id"])["role"] not in ADMIN_ROLES:
                raise SignatureError("forbidden")
            check_config(result)
            return result

        def check_pin() -> None:
            if op == "related" and args["entity_id"] not in self.engine.store.visible(actor):
                raise SignatureError("not_found")

        check_pin()
        items, timeline, labels = await asyncio.wrap_future(
            asyncio.run_coroutine_threadsafe(self._async_read(op, args), hass.loop)
        )
        # The worker owns policy. Recheck after all HA I/O and before releasing any data.
        manager = self._member(actor, msg["device_id"])["role"] in ADMIN_ROLES
        check_pin()
        if timeline is not None:
            return timeline
        visible = None if manager else set(self.engine.store.visible(actor))
        names = frozenset(
            name for ref, name in labels if name and visible is not None and ref not in visible
        )

        def summary(row: CatalogItem) -> dict[str, Any]:
            result = row.summary.copy()
            if visible is not None:
                result["editable"] = False
                # An HA-generated object ID often repeats the friendly name.
                ref = result["entity_id"]
                slug = ref.partition(".")[2].replace("_", " ")
                if any(name.casefold().replace("_", " ") in slug for name in names):
                    result["entity_id"] = f"{ref.partition('.')[0]}.redacted_{result['id'][-16:]}"
                result["name"] = mask_result({"alias": result["name"]}, visible, names).get(
                    "alias", "[redacted]"
                )
            return result

        if "id" not in args:
            return {"items": [summary(row) for row in items]}
        item, = items
        check_depth(item.config)
        config = json.loads(json_dumps(item.config))
        check_config(config)
        return {
            "item": summary(item),
            "hash": digest(config),
            "config": mask_result(item.projection(config), visible, names),
        }

    async def _async_read(
        self, op: str, args: dict[str, str]
    ) -> tuple[list[CatalogItem], dict | None, list[tuple[str, str | None]]]:
        """HA loop only. Snapshot the registry alongside the data, without accessing worker policy."""
        hass = self.engine.hass
        if op == "related":
            items = await async_related_items(hass, args["entity_id"])
        else:
            domain = op.partition(".")[0]
            if domain == "trace":
                domain = args["id"].partition("_")[0]
                if domain not in ("automation", "script"):
                    raise SignatureError("not_found")
            items = await async_catalog(hass, domain)
            if "id" in args:
                item = next((i for i in items if i.summary["id"] == args["id"]), None)
                if item is None:
                    raise SignatureError("not_found")
                if op.startswith("trace."):
                    timeline = await async_timeline(hass, domain, item.trace_id, args.get("run_id"))
                    return [], timeline, []
                items = [item]

        # Include unmirrored entities and disabled registry entries. Device actions can
        # use registry UUIDs instead of entity IDs. Treat mixed devices conservatively.
        labels = [(s.entity_id, s.name) for s in hass.states.async_all() if s.domain not in _KINDS]
        for entry in er.async_get(hass).entities.values():
            if entry.domain not in _KINDS:
                labels.extend(
                    (entry.entity_id, name)
                    for name in (
                        entry.name, entry.original_name, entry.device_id, entry.id,
                        *er.async_get_entity_aliases(hass, entry),
                    )
                )
        return items, None, labels

    def _authorize(self, body: dict[str, Any]) -> None:
        store = self.engine.store
        if body["link_id"] != store.link_id:
            raise SignatureError("wrong_link")
        if type(body["tunnel_epoch"]) is not int or body["tunnel_epoch"] != self.engine.tunnel.epoch:
            raise SignatureError("stale_epoch")
        if (body["op"].endswith(".run") or body["op"] == "blueprint.import") and not store.connected:
            raise SignatureError("offline")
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

    async def execute(self, body: dict[str, Any]) -> str | dict:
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
                outcome = previous[3]
                if isinstance(outcome, dict) and "path" in outcome:
                    catalog = await self.query({
                        "type": "automation.query", "request_id": command_id,
                        "member_id": body["actor"], "device_id": body["device_id"],
                        "op": "blueprint.list", "args": {},
                    })
                    self._authorize(body)
                    return next((i for i in catalog["items"] if i["path"] == outcome["path"]), "not_found")
                if isinstance(outcome, dict) and "id" in outcome:
                    # Never persist config or credentials in the retry cache.
                    data = await self.query({
                        "type": "automation.query", "request_id": command_id,
                        "member_id": body["actor"], "device_id": body["device_id"],
                        "op": body["op"].partition(".")[0] + ".get", "args": {"id": outcome["id"]},
                    })
                    self._authorize(body)
                    if data["hash"] != outcome["hash"]:
                        return {"message": "version_conflict", "current": data}
                    return data
                return outcome
            start = time.monotonic()
            while self._times and self._times[0] <= start - 60:
                self._times.popleft()
            if len(self._times) >= WRITES_PER_MINUTE:
                raise SignatureError("rate_limited")
            self._times.append(start)
            nonce_hash = None
            if requires_approval(body["op"], config) or "approval" in body:
                nonce_hash = self._approval(body, now)

            def recheck() -> None:
                self._authorize(body)
                if nonce_hash:
                    self._approval(body, self.engine.store.clock.now())

            async def authorize() -> None:
                await asyncio.wrap_future(self.engine._on_worker(recheck))

            result: str | dict = "unsupported_ha"
            if const.__short_version__ in {"2026.11", "2026.12"}:  # _payload checked _WRITES
                try:
                    hass = self.engine.hass
                    task = (
                        async_import(hass, config["url"], authorize) if body["op"] == "blueprint.import"
                        else async_apply(hass, body, config, authorize)
                    )
                    result = await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(task, hass.loop))
                except SignatureError as err:
                    result = err.code
                except Exception:
                    result = "unsupported_ha"
            if isinstance(result, dict) and "path" in result:
                outcome = {"path": result["path"]}
            elif isinstance(result, dict) and "item" in result:
                outcome = {"id": result["item"]["id"], "hash": result["hash"]}
            elif isinstance(result, dict) and "message" in result:
                outcome = result["message"]
            else:
                outcome = result
            self.results[command_id] = [now + COMMAND_MAX_TTL, fingerprint, nonce_hash, outcome]
            self.engine.persist()
            self._authorize(body)
            return result
