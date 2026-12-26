"""Hard-coded command allowlist, sensitivity rules, step-up challenges and exactly-once execution.

The backend cannot widen anything in this file: extending it takes a plugin release.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import math
import secrets
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from homeassistant.const import UnitOfTemperature
from homeassistant.core import Context, HomeAssistant
from homeassistant.util.unit_conversion import TemperatureConverter

from .audit import AuditSpool
from .const import (
    CHALLENGE_TTL,
    DEDUPE_TTL,
    MAX_CHALLENGES,
    MAX_CHALLENGES_PER_DEVICE,
    MAX_DEDUPE,
    MAX_DEDUPE_PER_DEVICE,
    SERVICE_TIMEOUT,
    TEMP_MAX_C,
    TEMP_MIN_C,
)
from .identity import LinkIdentity
from .policy import LEVELS, PolicyStore, Session
from .signing import DOMAIN_STEPUP, SignatureError, b64u, seal, verify_approval
from .state_mirror import EntityView, StateMirror, async_live_view

_LOGGER = logging.getLogger(__name__)

# (domain, action) -> (HA service, allowed params, required params)
ACTIONS: dict[tuple[str, str], tuple[str, frozenset[str], frozenset[str]]] = {
    ("light", "turn_on"): ("turn_on", frozenset({"brightness"}), frozenset()),
    ("light", "turn_off"): ("turn_off", frozenset(), frozenset()),
    ("switch", "turn_on"): ("turn_on", frozenset(), frozenset()),
    ("switch", "turn_off"): ("turn_off", frozenset(), frozenset()),
    ("input_boolean", "turn_on"): ("turn_on", frozenset(), frozenset()),
    ("input_boolean", "turn_off"): ("turn_off", frozenset(), frozenset()),
    ("climate", "set_temperature"): (
        "set_temperature", frozenset({"temperature"}), frozenset({"temperature"}),
    ),
    ("climate", "set_hvac_mode"): (
        "set_hvac_mode", frozenset({"hvac_mode"}), frozenset({"hvac_mode"}),
    ),
    ("cover", "open"): ("open_cover", frozenset(), frozenset()),
    ("cover", "close"): ("close_cover", frozenset(), frozenset()),
    ("cover", "stop"): ("stop_cover", frozenset(), frozenset()),
    ("lock", "lock"): ("lock", frozenset(), frozenset()),
    ("lock", "unlock"): ("unlock", frozenset(), frozenset()),
    ("lock", "open"): ("open", frozenset(), frozenset()),
    ("alarm_control_panel", "arm_away"): ("alarm_arm_away", frozenset({"code"}), frozenset()),
    ("alarm_control_panel", "arm_home"): ("alarm_arm_home", frozenset({"code"}), frozenset()),
    ("alarm_control_panel", "arm_night"): ("alarm_arm_night", frozenset({"code"}), frozenset()),
    ("alarm_control_panel", "disarm"): ("alarm_disarm", frozenset({"code"}), frozenset()),
}
HVAC_MODES = frozenset({"off", "heat", "cool", "heat_cool", "auto", "dry", "fan_only"})
HEATING_MODES = frozenset({"heat", "heat_cool", "auto"})
GUARDED_COVERS = frozenset({"garage", "gate", "door"})
NEEDS_ORDINARY_MARK = frozenset({"switch", "input_boolean", "cover"})
UNUSABLE_STATES = frozenset({"unavailable", "unknown"})
MAX_GROUP_DEPTH = 5


@dataclass(frozen=True, slots=True)
class ServiceCall:
    entity_id: str
    action: str
    params: tuple[tuple[str, str], ...]
    domain: str
    service: str
    data: Mapping[str, Any]

    @property
    def signed_params(self) -> tuple[tuple[str, str], ...]:
        return tuple((k, v) for k, v in self.params if k != "code")

    def matches_challenge(self, other: ServiceCall) -> bool:
        return (self.entity_id, self.action, self.domain, self.service, self.signed_params) == (
            other.entity_id, other.action, other.domain, other.service, other.signed_params,
        )

    def dedupe_params(self) -> tuple[tuple[str, str], ...]:
        return tuple(
            (k, hashlib.sha256(v.encode()).hexdigest() if k == "code" else v) for k, v in self.params
        )


def build_call(entity_id: Any, action: Any, params: Any) -> ServiceCall:
    """Allowlist check. Only values parsed here ever reach HA."""
    if not isinstance(entity_id, str) or not isinstance(action, str):
        raise SignatureError("bad_request")
    if not isinstance(params, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in params.items()
    ):
        raise SignatureError("bad_request", "params must map strings to strings")
    domain, dot, name = entity_id.partition(".")
    spec = ACTIONS.get((domain, action))
    if spec is None:
        raise SignatureError("not_allowed")
    if not dot or not name or not name.replace("_", "").isalnum() or entity_id != entity_id.lower():
        raise SignatureError("bad_request", "one entity per command")
    service, allowed, required = spec
    if not set(params) <= allowed or not required <= set(params):
        raise SignatureError("not_allowed", "parameters")
    data: dict[str, Any] = {"entity_id": entity_id}
    try:
        if "brightness" in params:
            data["brightness"] = int(params["brightness"])
            if not 0 <= data["brightness"] <= 255:
                raise ValueError
        if "temperature" in params:
            data["temperature"] = float(params["temperature"])
            if not math.isfinite(data["temperature"]):
                raise ValueError
    except ValueError as err:
        raise SignatureError("bad_request", "parameter value") from err
    if "hvac_mode" in params:
        if params["hvac_mode"] not in HVAC_MODES:
            raise SignatureError("bad_request", "hvac_mode")
        data["hvac_mode"] = params["hvac_mode"]
    if "code" in params:
        code = params["code"]
        if not code or len(code) > 32 or not all(0x20 <= ord(ch) <= 0x7E for ch in code):
            raise SignatureError("bad_request", "parameter value")
        data["code"] = code
    return ServiceCall(entity_id, action, tuple(sorted(params.items())), domain, service, data)


def is_sensitive(
    call: ServiceCall,
    lookup: Callable[[str], EntityView | None],
    ordinary: set[str],
    pinned: set[str],
    temperature_unit: str,
) -> bool:
    """Judged from the action and HA's current state, never from a backend flag."""
    if call.domain == "lock" and call.action in ("unlock", "open"):
        return True
    if call.domain == "alarm_control_panel":
        if call.action == "disarm":
            return True
        view = lookup(call.entity_id)
        if view is None or view.state != "disarmed":
            return True
        return call.entity_id in pinned
    if call.entity_id in pinned:
        return True
    view = lookup(call.entity_id)
    if view is None:
        return True
    if call.domain == "climate":
        if call.action == "set_temperature":
            celsius = TemperatureConverter.convert(
                call.data["temperature"], temperature_unit, UnitOfTemperature.CELSIUS
            )
            return not TEMP_MIN_C <= celsius <= TEMP_MAX_C
        return view.state in HEATING_MODES | UNUSABLE_STATES and (
            call.data["hvac_mode"] not in HEATING_MODES
        )
    if call.domain == "cover" and call.action == "stop":
        return False
    if call.domain == "cover" and view.device_classes & GUARDED_COVERS:
        return True  # before the "ordinary" mark: these can never be downgraded
    if call.domain in NEEDS_ORDINARY_MARK and call.entity_id not in ordinary:
        return True
    return call.domain != "lock" and _group_hides_sensitive(view, lookup, ordinary, pinned)


def _group_hides_sensitive(
    view: EntityView,
    lookup: Callable[[str], EntityView | None],
    ordinary: set[str],
    pinned: set[str],
) -> bool:
    """A group is as sensitive as its most sensitive member. Unknown members count as sensitive."""
    seen = {view.entity_id}
    queue = deque((member, 1) for member in view.group_members)
    while queue:
        entity_id, depth = queue.popleft()
        if entity_id in seen:
            continue
        seen.add(entity_id)
        member = lookup(entity_id)
        domain = entity_id.partition(".")[0]
        if (
            member is None
            or depth > MAX_GROUP_DEPTH
            or entity_id in pinned
            or domain not in ("light", *NEEDS_ORDINARY_MARK)
            or (domain in NEEDS_ORDINARY_MARK and entity_id not in ordinary)
            or (domain == "cover" and member.device_classes & GUARDED_COVERS)
        ):
            return True
        queue.extend((child, depth + 1) for child in member.group_members)
    return False


@dataclass(frozen=True, slots=True)
class Challenge:
    """Everything the signature must cover, as the PLUGIN recorded it."""

    session: Session
    command_id: str
    call: ServiceCall
    state: str
    nonce: str
    expires_at: int


@dataclass(slots=True)
class _Executed:
    fingerprint: tuple[Any, ...]
    device_id: str
    expires_at: int
    outcome: asyncio.Future[str | None]


class CommandExecutor:
    """Runs on the worker thread; only ``_async_run_on_ha`` runs on HA's loop."""

    def __init__(
        self,
        hass: HomeAssistant,
        store: PolicyStore,
        mirror: StateMirror,
        identity: LinkIdentity,
        home_name: str,
        audit: AuditSpool,
        alarm_codes: Mapping[str, str] | None = None,
    ) -> None:
        self._hass = hass
        self._store = store
        self._mirror = mirror
        self._identity = identity
        self._home_name = home_name
        self._audit = audit
        self._alarm_codes: dict[str, str] = {
            k: v for k, v in (alarm_codes or {}).items() if isinstance(k, str) and isinstance(v, str) and v
        }
        self._challenges: dict[str, Challenge] = {}
        self._executed: dict[str, _Executed] = {}
        self._tasks: set[asyncio.Task[None]] = set()

    def _authorize(self, session: Session, call: ServiceCall) -> tuple[EntityView, int]:
        self._store.check_session(session)
        level = self._store.level(session.member_id, call.entity_id)
        view = self._mirror.view(call.entity_id)
        if level < LEVELS["view"] or view is None:
            raise SignatureError("not_visible")
        if level < LEVELS["control"]:
            raise SignatureError("forbidden")
        return view, level

    def _sensitive(self, call: ServiceCall, lookup: Callable[[str], EntityView | None]) -> bool:
        return is_sensitive(
            call, lookup, self._store.ordinary, self._store.pinned,
            self._hass.config.units.temperature_unit,
        )

    # --- step 1-2: challenge ------------------------------------------------------

    def create_challenge(self, session: Session, msg: Mapping[str, Any]) -> dict[str, str]:
        request_id, command_id = msg.get("request_id"), msg.get("command_id")
        if not _is_id(request_id) or not _is_id(command_id):
            raise SignatureError("bad_request")
        if isinstance(msg.get("params"), dict) and "code" in msg["params"]:
            raise SignatureError("bad_request", "code not allowed in challenge")
        call = build_call(msg.get("entity_id"), msg.get("action"), msg.get("params", {}))
        view, level = self._authorize(session, call)
        if not self._sensitive(call, self._mirror.view):
            raise SignatureError("bad_request", "no approval needed")
        if level < LEVELS["control_sensitive"]:
            raise SignatureError("forbidden")
        self._store.check_sensitive_allowed(session)
        if view.state in UNUSABLE_STATES:
            raise SignatureError("state_changed", "entity unavailable")

        now = self._store.clock.now()
        self._challenges = {n: c for n, c in self._challenges.items() if c.expires_at > now}
        mine = sum(c.session.device_id == session.device_id for c in self._challenges.values())
        if mine >= MAX_CHALLENGES_PER_DEVICE or len(self._challenges) >= MAX_CHALLENGES:
            raise SignatureError("rate_limited")

        nonce = b64u(secrets.token_bytes(32))
        challenge = Challenge(session, command_id, call, view.state, nonce, now + CHALLENGE_TTL)
        self._challenges[nonce] = challenge
        info = self._mirror.catalog[call.entity_id]
        return seal(
            DOMAIN_STEPUP,
            "link",
            self._identity.link_key,
            {
                "home_id": self._store.home_id,
                "link_id": self._store.link_id,
                "home_name": self._home_name,
                "member_id": session.member_id,
                "device_id": session.device_id,
                "command_id": command_id,
                "entity_id": call.entity_id,
                "entity_name": info.name,
                "area": info.area,
                "floor": info.floor,
                "state": view.state,
                "action": call.action,
                "params": dict(call.params),
                "nonce": nonce,
                "expires_at": challenge.expires_at,
            },
        )

    # --- step 6: verify -----------------------------------------------------------

    def _consume_approval(
        self, session: Session, command_id: str, call: ServiceCall, approval: Any, pubkey: str
    ) -> Challenge:
        if not isinstance(approval, dict) or not isinstance(approval.get("nonce"), str):
            raise SignatureError("bad_request", "approval")
        challenge = self._challenges.get(approval["nonce"])
        if challenge is None or (challenge.session.member_id, challenge.session.device_id) != (
            session.member_id, session.device_id,
        ):
            raise SignatureError("replayed")
        del self._challenges[challenge.nonce]  # one attempt, whatever happens next
        if self._store.clock.now() >= challenge.expires_at:
            raise SignatureError("expired")
        if (
            challenge.command_id != command_id
            or not challenge.call.matches_challenge(call)
            or approval.get("expires_at") != challenge.expires_at
        ):
            raise SignatureError("bad_signature", "does not match the challenge")
        verify_approval(
            pubkey,
            {
                "home_id": self._store.home_id,
                "link_id": self._store.link_id,
                "member_id": challenge.session.member_id,
                "device_id": challenge.session.device_id,
                "command_id": challenge.command_id,
                "entity_id": challenge.call.entity_id,
                "action": challenge.call.action,
                "params": dict(challenge.call.params),
                "nonce": challenge.nonce,
                "expires_at": challenge.expires_at,
            },
            approval.get("sig"),
            self._store.clock.now(),
        )
        return challenge

    async def submit(self, session: Session, msg: Mapping[str, Any]) -> str | None:
        """Returns None when done, else the error code from HA. Raises SignatureError if refused."""
        command_id = msg.get("command_id")
        if not _is_id(command_id):
            raise SignatureError("bad_request")
        call = build_call(msg.get("entity_id"), msg.get("action"), msg.get("params", {}))
        fingerprint = (
            session.member_id,
            session.device_id,
            call.entity_id,
            call.action,
            call.dedupe_params(),
        )
        self._store.check_session(session)
        if (previous := self._executed.get(command_id)) is not None:
            if previous.fingerprint != fingerprint:
                raise SignatureError("replayed", "command_id reused")
            return await asyncio.shield(previous.outcome)

        _, level = self._authorize(session, call)
        sensitive = self._sensitive(call, self._mirror.view)
        challenge = None
        if sensitive or msg.get("approval") is not None:
            if level < LEVELS["control_sensitive"]:
                raise SignatureError("forbidden")
            approver = self._store.check_sensitive_allowed(session)
            if msg.get("approval") is None:
                raise SignatureError("approval_required")
            if self._audit.full:  # before the approval is used up and the command_id is taken
                raise SignatureError("rate_limited", "audit spool full")
            challenge = self._consume_approval(
                session, command_id, call, msg["approval"], approver["approval_pubkey"]
            )

        entry = self._reserve(command_id, fingerprint, session.device_id)
        self._audit.add(
            "command", sensitive,
            command_id=command_id, member_id=session.member_id, device_id=session.device_id,
            entity_id=call.entity_id, action=call.action, origin=session.origin,
        )
        # Detached from the connection: losing the socket must not lose or repeat the command.
        task = asyncio.create_task(self._run(call, challenge, entry, command_id, sensitive))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return await asyncio.shield(entry.outcome)

    def _reserve(
        self, command_id: str, fingerprint: tuple[Any, ...], device_id: str
    ) -> _Executed:
        now = self._store.clock.now()
        mine = sum(e.device_id == device_id for e in self._executed.values())
        if len(self._executed) >= MAX_DEDUPE or mine >= MAX_DEDUPE_PER_DEVICE:
            self._executed = {k: e for k, e in self._executed.items() if e.expires_at > now}
            mine = sum(e.device_id == device_id for e in self._executed.values())
            if len(self._executed) >= MAX_DEDUPE or mine >= MAX_DEDUPE_PER_DEVICE:
                raise SignatureError("rate_limited")  # never forget a live command_id
        entry = _Executed(
            fingerprint, device_id, now + DEDUPE_TTL, asyncio.get_running_loop().create_future()
        )
        self._executed[command_id] = entry
        return entry

    async def _run(
        self,
        call: ServiceCall,
        challenge: Challenge | None,
        entry: _Executed,
        command_id: str,
        sensitive: bool,
    ) -> None:
        code: str | None = "unknown_result"  # whatever goes wrong, the call may have reached HA
        try:
            code = await asyncio.wrap_future(
                asyncio.run_coroutine_threadsafe(
                    self._async_run_on_ha(call, challenge), self._hass.loop
                )
            )
        except Exception:
            _LOGGER.exception("Home3D command %s failed", command_id)
        finally:
            if not entry.outcome.done():
                entry.outcome.set_result(code)
            self._audit.add("result", sensitive, command_id=command_id, code=code or "done")

    async def _async_run_on_ha(self, call: ServiceCall, challenge: Challenge | None) -> str | None:
        """Final check and service call in the same loop iteration, so the state cannot move."""

        def lookup(entity_id: str) -> EntityView | None:
            return async_live_view(self._hass, entity_id)

        view = lookup(call.entity_id)
        if view is None or view.state in UNUSABLE_STATES:
            return "state_changed"
        if challenge is not None and view.state != challenge.state:
            return "state_changed"
        if challenge is None and self._sensitive(call, lookup):
            return "state_changed"
        service_data = dict(call.data)
        if (
            call.domain == "alarm_control_panel"
            and "code" not in service_data
            and (stored_code := self._alarm_codes.get(call.entity_id))
        ):
            service_data["code"] = stored_code
        task = self._hass.async_create_task(
            self._hass.services.async_call(
                call.domain, call.service, service_data, blocking=True, context=Context()
            ),
            f"home3d {call.action}",
        )
        done, _ = await asyncio.wait({task}, timeout=SERVICE_TIMEOUT)
        if not done:
            task.add_done_callback(_consume_exception)
            return "unknown_result"  # still running; the command_id stays taken, so it runs once
        if (err := task.exception()) is not None:
            detail = type(err).__name__ if call.domain == "alarm_control_panel" else err
            _LOGGER.warning("Service call for %s failed: %s", call.entity_id, detail)
            return "ha_error"
        return None


def _consume_exception(task: asyncio.Task[Any]) -> None:
    if not task.cancelled() and (err := task.exception()) is not None:
        _LOGGER.warning("Late service call failure: %s", err)


def _is_id(value: Any) -> bool:
    return isinstance(value, str) and 0 < len(value) <= 128 and value.isascii()
