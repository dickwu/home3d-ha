"""Outbound tunnel to the backend. Only the messages in contract section 5 exist here."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import random
import secrets
import time
from collections import deque
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import aiohttp
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.json import json_dumps

from . import const
from .automation import AutomationBridge, valid_id
from .const import (
    BACKOFF_MAX,
    BACKOFF_MIN,
    COMMAND_MAX_TTL,
    FROZEN_RETRY,
    HEARTBEAT_INTERVAL,
    HISTORY_MAX_ENTITIES,
    HISTORY_MAX_INFLIGHT,
    HISTORY_MAX_POINTS,
    HISTORY_MAX_RANGE,
    LINK_PROBLEMS,
    MAX_CONTROL_QUEUE,
    MAX_DEDUPE,
    REGISTRY_ACK_TIMEOUT,
    REGISTRY_BYTES,
    STATE_BATCH_BYTES,
    TUNNEL_IDLE_TIMEOUT,
    TUNNEL_MAX_MESSAGE_BYTES,
    USER_AGENT,
    VERSION,
)
from .grouping import RegistryWriter
from .policy import ADMIN_ROLES, Session
from .signing import (
    DOMAIN_AUTOMATION,
    DOMAIN_COMMAND,
    DOMAIN_CONTACT,
    DOMAIN_GROUPING,
    DOMAIN_WATCH,
    SignatureError,
    b64u,
    open_envelope,
    parse_message,
)

if TYPE_CHECKING:
    from .engine import Home3DEngine

_LOGGER = logging.getLogger(__name__)
MAX_INFLIGHT = 32
GROUPING_PER_MINUTE = 60
MAX_TOKEN = 1024
STABLE_AFTER = 30.0
FRAME_ROOM = 100  # the JSON around the rows of a frame


class LinkRefused(Exception):
    """One of ``LINK_PROBLEMS``. Only a person can clear it."""


def tunnel_url(base: str) -> str:
    """wss:// everywhere; plain ws:// only to this machine (development)."""
    parts = urlsplit(base)
    if parts.scheme == "ws" and parts.hostname not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("plain ws:// is only allowed to localhost")
    if parts.scheme not in ("ws", "wss"):
        raise ValueError("realtime URL must be wss://")
    return base.rstrip("/") + "/tunnel"


def split_rows(rows: Iterable[str], limit: int) -> Iterator[list[str]]:
    """Group JSON rows, none longer than ``limit`` alone, into frames of at most ``limit`` bytes."""
    frame: list[str] = []
    size = FRAME_ROOM
    for row in rows:
        length = len(row.encode()) + 1
        if frame and size + length > limit:
            yield frame
            frame, size = [], FRAME_ROOM
        frame.append(row)
        size += length
    if frame:
        yield frame


class TunnelClient:
    def __init__(self, engine: Home3DEngine, url: str) -> None:
        self._engine = engine
        self._url = tunnel_url(url)
        self._ws: aiohttp.ClientWebSocketResponse | None = None
        self._epoch: int | None = None
        self._control: deque[dict[str, Any]] = deque()
        self._wake = asyncio.Event()
        self._dirty: set[str] = set()
        self._watched: frozenset[str] = frozenset()
        self._watch_until = 0
        self._registry_due = False
        self._registry_unacked: int | None = None
        self._registry_timer: asyncio.TimerHandle | None = None
        self._events_due = False
        self._audit_due = False
        self._seen_watches: dict[str, int] = {}
        self._health_nonce: str | None = None
        self._tasks: set[asyncio.Task[Any]] = set()
        self._history: set[asyncio.Task[Any]] = set()
        self.automation = AutomationBridge(engine)
        self._grouping = RegistryWriter(engine.hass, engine.mirror)
        self._grouping_lock = asyncio.Lock()
        self._grouping_times: deque[float] = deque()
        self.grouping_results: dict[str, list[Any]] = {}

    # --- called by the engine (same thread) ----------------------------------------

    @property
    def epoch(self) -> int | None:
        return self._epoch

    def send(self, msg: dict[str, Any]) -> None:
        if self._epoch is None:
            return
        if len(self._control) >= MAX_CONTROL_QUEUE * 4:
            _LOGGER.warning("Tunnel is not draining, reconnecting")
            self._spawn(self._drop(), self._tasks)
            return
        self._control.append(msg)
        self._wake.set()

    def mark_dirty(self, entity_ids: set[str]) -> None:
        if self._watched and (changed := entity_ids & self._watched):
            self._dirty |= changed
            self._wake.set()

    def policy_changed(self) -> None:
        """Watched entities and their attributes may have become visible."""
        self.mark_dirty(set(self._watched))

    def registry_changed(self) -> None:
        self._registry_due = True
        self._wake.set()

    def events_added(self) -> None:
        self._events_due = True
        self._wake.set()

    def stop_watching(self) -> None:
        self._watched, self._dirty = frozenset(), set()

    def remote_access_changed(self, enabled: bool) -> None:
        """Tells the backend at once; it answers "on" with a fresh ``watch.set``."""
        if not enabled:
            self.stop_watching()
        self._send_health(enabled)
        if enabled:
            self.events_added()

    # --- connection -----------------------------------------------------------------

    async def run(self) -> None:
        backoff = BACKOFF_MIN
        timeout = aiohttp.ClientTimeout(total=None, connect=15, sock_connect=15)
        async with aiohttp.ClientSession(
            timeout=timeout, headers={"User-Agent": USER_AGENT}
        ) as http:
            while True:
                started, drained = time.monotonic(), False
                try:
                    drained = await self._connect_once(http)
                except LinkRefused as err:
                    self._engine.link_problem(str(err))
                    await asyncio.sleep(FROZEN_RETRY)
                    continue
                except (
                    aiohttp.ClientError, OSError, TimeoutError, SignatureError, HomeAssistantError,
                ) as err:
                    _LOGGER.debug("Tunnel attempt failed: %s: %s", type(err).__name__, err)
                except Exception:
                    _LOGGER.exception("Unexpected tunnel error")
                if drained or time.monotonic() - started > STABLE_AFTER:
                    backoff = BACKOFF_MIN
                if drained:
                    continue  # the random spread already happened in _drain
                await asyncio.sleep(backoff * random.uniform(0.5, 1.0))
                backoff = min(backoff * 2, BACKOFF_MAX)

    async def _connect_once(self, http: aiohttp.ClientSession) -> bool:
        helpers: list[asyncio.Task[Any]] = []
        drained = False
        async with http.ws_connect(
            self._url, max_msg_size=TUNNEL_MAX_MESSAGE_BYTES, compress=0,
            timeout=aiohttp.ClientWSTimeout(ws_close=2),
        ) as ws:
            self._ws = ws
            try:
                await self._login(ws)
                helpers = [
                    asyncio.create_task(self._writer(ws)), asyncio.create_task(self._heartbeat())
                ]
                while True:
                    msg = await self._receive(ws, TUNNEL_IDLE_TIMEOUT)
                    if msg is None:
                        return drained
                    if msg["type"] == "drain":
                        drained = True
                        self._drain(msg.get("within_ms"))
                    elif msg["type"] == "error":
                        self._backend_error(msg.get("code"))
                    else:
                        self._handle(msg)
            finally:
                for task in (*helpers, *self._history):
                    task.cancel()
                await asyncio.gather(*helpers, *self._history, return_exceptions=True)
                self._ws = None
                self._epoch = self._health_nonce = None
                self._control.clear()
                self._registry_acked()
                self.stop_watching()
                self._engine.tunnel_state(connected=False)

    async def _receive(
        self, ws: aiohttp.ClientWebSocketResponse, timeout: float | None = None
    ) -> dict[str, Any] | None:
        """None when the connection is over."""
        frame = await ws.receive(timeout=timeout)
        if frame.type is aiohttp.WSMsgType.TEXT:
            return parse_message(frame.data)
        if frame.type is aiohttp.WSMsgType.CLOSE:
            self._backend_error(frame.extra)  # the reason, in case the error frame got lost
        if frame.type is aiohttp.WSMsgType.ERROR:  # e.g. a frame over the limit, again after every login
            _LOGGER.warning("Connection to Home3D ended with an error, reconnecting: %s", frame.data)
        return None

    async def _login(self, ws: aiohttp.ClientWebSocketResponse) -> None:
        engine = self._engine
        async with asyncio.timeout(15):
            challenge = await self._receive(ws) or {"type": ""}
            nonce = challenge.get("nonce")
            if challenge["type"] != "link.challenge" or not isinstance(nonce, str) or len(nonce) < 16:
                raise SignatureError("bad_request", "expected link.challenge")
            identity = engine.identity
            await ws.send_str(
                json_dumps(
                    {"type": "link.proof", "link_id": identity.link_id, "nonce": nonce,
                     "sig": identity.sign_link_proof(nonce), "version": VERSION,
                     "token": engine.token}
                )
            )
            reply = await self._receive(ws) or {"type": ""}
        if reply["type"] == "error":
            self._backend_error(reply.get("code"))
        epoch, token = reply.get("tunnel_epoch"), reply.get("next_token")
        if (
            reply["type"] != "link.ok"
            or type(epoch) is not int
            or not isinstance(token, str)
            or not 0 < len(token) <= MAX_TOKEN
        ):
            raise SignatureError("bad_request", "link refused")
        if reply.get("home_id") != engine.store.home_id:
            raise SignatureError("wrong_home")
        # The old token ends with this confirmation, so the new one must be on disk first. A crash in
        # between is safe: the backend accepts both until it has seen link.token_stored.
        await engine.store_token(token)
        digest = b64u(hashlib.sha256(token.encode()).digest())
        await ws.send_str(json_dumps({"type": "link.token_stored", "token_sha256": digest}))
        engine.link_problem(None)
        self._epoch = epoch
        self._registry_due = self._events_due = self._audit_due = True
        engine.events.new_connection()
        self._wake.set()
        engine.tunnel_state(connected=True)

    def _backend_error(self, code: Any) -> None:
        if code in LINK_PROBLEMS:
            raise LinkRefused(code)
        _LOGGER.debug("Backend reported: %s", str(code)[:40])

    async def _drop(self) -> None:
        if self._ws is not None:
            await self._ws.close()

    def _spawn(self, coro: Any, group: set[asyncio.Task[Any]]) -> None:
        task = asyncio.create_task(coro)
        group.add(task)
        task.add_done_callback(group.discard)

    def _drain(self, within_ms: Any) -> None:
        within = within_ms if type(within_ms) is int else 30_000
        delay = random.uniform(0, min(max(within, 0), 60_000) / 1000)

        async def later(ws: aiohttp.ClientWebSocketResponse | None) -> None:
            await asyncio.sleep(delay)
            if ws is not None and ws is self._ws:
                await ws.close()

        self._spawn(later(self._ws), self._tasks)

    async def _heartbeat(self) -> None:
        """The first one goes out right after login, so that contact is on record at once."""
        while True:
            self._send_health(self._engine.remote_access)
            await asyncio.sleep(HEARTBEAT_INTERVAL)

    def _send_health(self, remote_access: bool) -> None:
        self._health_nonce = b64u(secrets.token_bytes(16))
        self.send({"type": "health", "t": int(time.time()), "nonce": self._health_nonce,
                   "remote_access": remote_access})

    # --- writer ---------------------------------------------------------------------

    async def _send_control(self, ws: aiohttp.ClientWebSocketResponse) -> None:
        while self._control:
            await ws.send_str(json_dumps(self._control.popleft()))

    async def _send_registry(self, ws: aiohttp.ClientWebSocketResponse) -> None:
        registry = self._engine.mirror.registry
        frame = json_dumps(
            {"type": "registry.sync", "revision": registry.revision,
             "floors": [floor.row() for floor in registry.floors],
             "areas": [area.row() for area in registry.areas], "entities": []}
        ).removesuffix("]}")
        rows = [json_dumps(entity.row()) for entity in registry.entities]
        budget = REGISTRY_BYTES - len(frame.encode())
        fitting = next(split_rows(rows, budget), [])
        # Registry sync replaces the previous catalog. Never evict devices for optional hints.
        if len(fitting) < len(rows):
            _LOGGER.warning("Registry too large, omitting optional grouping metadata")
            rows = [json_dumps(entity.row(grouping=False)) for entity in registry.entities]
            fitting = next(split_rows(rows, budget), [])
        if len(fitting) < len(rows):
            _LOGGER.warning(
                "Entity list is too big: %s of %s entities left out",
                len(rows) - len(fitting), len(rows),
            )
        await ws.send_str(f"{frame}{','.join(fitting)}]}}")
        self._registry_acked()
        self._registry_unacked = registry.revision
        self._registry_timer = asyncio.get_running_loop().call_later(
            REGISTRY_ACK_TIMEOUT, self.registry_changed
        )

    def _registry_acked(self) -> None:
        self._registry_unacked = None
        if self._registry_timer is not None:
            self._registry_timer.cancel()
            self._registry_timer = None

    async def _send_events(self, ws: aiohttp.ClientWebSocketResponse) -> None:
        while self._engine.remote_access and (events := self._engine.events.take()):
            await ws.send_str(json_dumps({"type": "event.batch", "events": events}))

    def audit_changed(self) -> None:
        self._audit_due = True
        self._wake.set()

    async def _send_audit(self, ws: aiohttp.ClientWebSocketResponse) -> None:
        if rows := self._engine.audit.take():
            await ws.send_str(
                json_dumps({"type": "audit.batch", "rows": rows, "suppressed": self._engine.audit.suppressed})
            )

    def _state_rows(self, entity_ids: Iterable[str]) -> Iterator[str]:
        """Only what somebody may see leaves the home, even if the backend asks for more."""
        engine = self._engine
        for entity_id in entity_ids:
            if entity_id not in engine.mirror.catalog:
                continue
            if (attrs := engine.store.shared.get(entity_id)) is None:
                continue
            row = engine.mirror.row_json(entity_id, attrs, STATE_BATCH_BYTES - FRAME_ROOM - 1)
            yield row or json_dumps(  # registered, but its integration has not made a state
                {"entity_id": entity_id, "state": None, "attributes": {}, "ts": time.time()}
            )

    async def _send_states(self, ws: aiohttp.ClientWebSocketResponse) -> None:
        dirty, self._dirty = self._dirty, set()
        for frame in split_rows(self._state_rows(sorted(dirty)), STATE_BATCH_BYTES):
            await self._send_control(ws)  # answers do not wait behind a large home
            if not self._watched:
                return
            await ws.send_str(f'{{"type":"state.batch","states":[{",".join(frame)}]}}')

    async def _writer(self, ws: aiohttp.ClientWebSocketResponse) -> None:
        try:
            while True:
                await self._wake.wait()
                self._wake.clear()
                await self._send_control(ws)
                if self._registry_due:
                    self._registry_due = False
                    await self._send_registry(ws)
                if self._events_due:  # after the registry: the backend must know the entities
                    self._events_due = False
                    await self._send_events(ws)
                if self._audit_due:
                    self._audit_due = False
                    await self._send_audit(ws)
                if self._dirty and self._engine.store.clock.now() >= self._watch_until:
                    self.stop_watching()
                if self._dirty:
                    await self._send_states(ws)
        except (ConnectionError, aiohttp.ClientError):
            pass
        except Exception:
            _LOGGER.exception("Unexpected error while sending")
        await ws.close()

    # --- messages from the backend ---------------------------------------------------

    def _handle(self, msg: dict[str, Any]) -> None:
        engine = self._engine
        try:
            match msg["type"]:
                case "trust.push":
                    engine.accept_backend_key(msg.get("backend_key"))
                case "policy.push":
                    engine.apply_policy(msg.get("policy"))
                case "revocations.push":
                    engine.apply_revocations(msg.get("revocations"))
                case "watch.set":
                    self._set_watch(self._open(DOMAIN_WATCH, msg.get("watch")))
                case "audit.applied":
                    seq = msg.get("seq")
                    if type(seq) is int and self._engine.audit.ack(seq):
                        self._engine.schedule_save()
                        if self._engine.audit.rows:
                            self._audit_due = True
                            self._wake.set()
                case "registry.applied":
                    if msg.get("revision") == self._registry_unacked:
                        self._registry_acked()
                case "event.applied":
                    self._events_applied(msg.get("event_ids"))
                case "history.query":
                    self._query_history(msg)
                case "stepup.request":
                    self._stepup(msg)
                case "automation.query":
                    if not valid_id(msg.get("request_id")):
                        raise SignatureError("bad_request")
                    if len(self._tasks) >= MAX_INFLIGHT:
                        self.send({"type": "automation.result", "request_id": msg["request_id"],
                                   "error": "rate_limited"})
                    else:
                        self._spawn(self._automation_query(msg, self._epoch), self._tasks)
                case "automation.execute":
                    body = open_envelope(DOMAIN_AUTOMATION, engine.store.backend_keys, msg.get("command"))
                    if not valid_id(body.get("command_id")) or msg.keys() != {"type", "command"}:
                        raise SignatureError("bad_request")
                    if len(self._tasks) >= MAX_INFLIGHT:
                        self.send({"type": "automation.result", "command_id": body["command_id"],
                                   "error": "rate_limited"})
                    else:
                        self._spawn(self._automation_execute(body, self._epoch), self._tasks)
                case "grouping.execute":
                    body = self._open(DOMAIN_GROUPING, msg.get("command"))
                    if len(self._tasks) >= MAX_INFLIGHT:
                        self.send({"type": "grouping.result", "command_id": body["command_id"],
                                   "status": "rejected", "error": "rate_limited"})
                    else:
                        self._spawn(self._run_grouping(body), self._tasks)
                case "command.execute":
                    self._execute(msg.get("command"))
                case "health.ack":
                    if msg.get("ack") is not None:  # null = the backend could not sign it
                        self._health_ack(msg["ack"])
                case _:
                    _LOGGER.debug("Ignoring unknown tunnel message")
        except SignatureError as err:
            _LOGGER.warning("Refused %s from backend: %s", str(msg["type"])[:40], err)

    def _error(self, code: str, request_id: Any) -> None:
        reply = {"type": "error", "code": code}
        if isinstance(request_id, str):
            reply["request_id"] = request_id
        self.send(reply)

    def _open(self, domain: str, env: Any) -> dict[str, Any]:
        """Backend-signed AND meant for this link, this connection and this moment."""
        store = self._engine.store
        body = open_envelope(domain, store.backend_keys, env)
        if body.get("link_id") != store.link_id:
            raise SignatureError("wrong_link")
        if body.get("tunnel_epoch") != self._epoch:
            raise SignatureError("stale_epoch")
        expires_at, now = body.get("expires_at"), store.clock.now()
        if type(expires_at) is not int or not isinstance(body.get("command_id"), str):
            raise SignatureError("bad_request")
        if now >= expires_at:
            raise SignatureError("expired")
        return body

    def _health_ack(self, env: Any) -> None:
        """Only an answer the backend signed for our latest ``health`` proves contact."""
        store = self._engine.store
        body = open_envelope(DOMAIN_CONTACT, store.backend_keys, env)
        if body.get("link_id") != store.link_id:
            raise SignatureError("wrong_link")
        if body.get("tunnel_epoch") != self._epoch:
            raise SignatureError("stale_epoch")
        if self._health_nonce is None or body.get("nonce") != self._health_nonce:
            raise SignatureError("replayed")
        self._health_nonce = None
        self._engine.contact()

    def _events_applied(self, event_ids: Any) -> None:
        if not isinstance(event_ids, list) or not all(isinstance(e, str) for e in event_ids):
            raise SignatureError("bad_request")
        self._engine.events_applied(event_ids)

    def _set_watch(self, body: dict[str, Any]) -> None:
        entities, now = body.get("entities"), self._engine.store.clock.now()
        resend = body.get("resend", True)
        if (
            not isinstance(entities, list)
            or not all(isinstance(e, str) for e in entities)
            or not isinstance(resend, bool)
        ):
            raise SignatureError("bad_request")
        self._seen_watches = {k: v for k, v in self._seen_watches.items() if v > now}
        if body["command_id"] in self._seen_watches:
            raise SignatureError("replayed")
        if len(self._seen_watches) >= MAX_DEDUPE:
            raise SignatureError("rate_limited")
        self._seen_watches[body["command_id"]] = body["expires_at"]
        if not self._engine.remote_access:
            _LOGGER.debug("Ignoring watch.set: remote access is switched off")
            return
        before = self._watched
        self._watched = frozenset(entities)
        self._watch_until = body["expires_at"]
        # A renewal keeps what is still unsent and adds only entities that were not watched yet.
        self._dirty = set(
            self._watched if resend else (self._dirty & self._watched) | (self._watched - before)
        )
        self._wake.set()

    # --- history --------------------------------------------------------------------

    def _query_history(self, msg: dict[str, Any]) -> None:
        request_id = msg.get("request_id")
        try:
            self._history_start(msg)  # visibility first: a refusal must not depend on the load
            if len(self._history) >= HISTORY_MAX_INFLIGHT:
                raise SignatureError("rate_limited")
        except SignatureError as err:
            self._error(err.code, request_id)
            return
        self._spawn(self._run_history(msg, _history_entities(msg)), self._history)

    def _history_start(self, msg: dict[str, Any]) -> int:
        """The earliest moment this member may see. Refuses the whole request otherwise."""
        if not self._engine.remote_access:
            raise SignatureError("forbidden", "remote access is switched off")
        entity_ids, catalog = _history_entities(msg), self._engine.mirror.catalog
        if not isinstance(msg["member_id"], str) or not all(e in catalog for e in entity_ids):
            raise SignatureError("not_visible")
        return self._engine.store.history_from(msg["member_id"], entity_ids)

    async def _run_history(self, msg: dict[str, Any], entity_ids: list[str]) -> None:
        try:
            end = min(msg["end"], self._engine.store.clock.now() + 1)
            start = max(msg["start"], end - HISTORY_MAX_RANGE, self._history_start(msg))
            points = min(msg["max_points"], HISTORY_MAX_POINTS)
            series = await self._engine.query_history(entity_ids, start, end, points)
            if self._history_start(msg) > start:  # the policy or the switch may have changed meanwhile
                raise SignatureError("not_visible")
        except SignatureError as err:
            self._error(err.code, msg["request_id"])
        except Exception:
            _LOGGER.exception("History query failed")
            self._error("unavailable", msg["request_id"])
        else:
            self.send({"type": "history.result", "request_id": msg["request_id"], "series": series})

    async def _automation_query(self, msg: dict[str, Any], epoch: int | None) -> None:
        reply = {"type": "automation.result", "request_id": msg["request_id"]}
        try:
            reply["data"] = await self.automation.query(msg)
        except SignatureError as err:
            reply["error"] = err.code
        except Exception:
            reply["error"] = "unsupported_ha"
        if epoch == self._epoch:
            self.send(reply)

    async def _automation_execute(self, body: dict[str, Any], epoch: int | None) -> None:
        try:
            result = await self.automation.execute(body)
        except SignatureError as err:
            result = err.code
        except Exception:
            result = "unsupported_ha"  # never log HA configuration or approval material
        if epoch == self._epoch:
            field = "error" if isinstance(result, str) else "data"
            self.send({"type": "automation.result", "command_id": body["command_id"], field: result})

    # --- Manager-only registry edits. Never accessible through service commands or LAN. ---

    def _authorize_grouping(self, body: dict[str, Any]) -> None:
        engine = self._engine
        store = engine.store
        now = store.clock.now()
        if not engine.remote_access:
            raise SignatureError("forbidden")
        if body["expires_at"] <= now:
            raise SignatureError("expired")
        if (
            body["expires_at"] > now + COMMAND_MAX_TTL
            or body.get("field") not in ("room", "tags", "name", "pull")
            or type(body.get("at_ms")) is not int or not 0 < body["at_ms"] <= body["expires_at"] * 1000
            or not all(isinstance(body.get(k), str) and body[k] for k in ("actor", "device_id"))
        ):
            raise SignatureError("bad_request")
        if type(body.get("policy_epoch")) is not int or body["policy_epoch"] != store.policy_epoch:
            raise SignatureError("stale_policy")
        member = store.check_standing(body["actor"], body["device_id"])
        if member["role"] not in ADMIN_ROLES:
            raise SignatureError("forbidden")
        if body["field"] != "pull":
            entity_id = body.get("entity_id")
            if (not isinstance(entity_id, str) or entity_id not in engine.mirror.catalog
                    or not store.level(body["actor"], entity_id)):
                raise SignatureError("not_visible")

    async def _run_grouping(self, body: dict[str, Any]) -> None:
        async with self._grouping_lock:
            engine = self._engine
            if body["tunnel_epoch"] != self._epoch:
                return
            command_id = body["command_id"]
            now = engine.store.clock.now()
            self.grouping_results = {
                key: value for key, value in self.grouping_results.items() if value[0] > now
            }
            if previous := self.grouping_results.get(command_id):
                self.send(previous[1])
                return
            reply = {"type": "grouping.result", "command_id": command_id, "status": "rejected"}
            start = time.monotonic()
            while self._grouping_times and self._grouping_times[0] <= start - 60:
                self._grouping_times.popleft()
            if len(self._grouping_times) >= GROUPING_PER_MINUTE:
                self.send(reply | {"error": "rate_limited"})
                return
            self._grouping_times.append(start)
            try:
                self._authorize_grouping(body)
                await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(
                    self._grouping.async_prepare(body), engine.hass.loop
                ))
                # A disconnect during the backup has no terminal outcome. Let
                # the backend sign the same request again for the next epoch.
                if body["tunnel_epoch"] != self._epoch:
                    return
                self._authorize_grouping(body)
                if body["field"] == "pull":
                    # Even an unchanged revision must cross the tunnel again.
                    self.registry_changed()
                    reply["status"] = "applied"
                else:
                    reply["status"] = await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(
                        self._grouping.async_apply(body), engine.hass.loop
                    ))
            except SignatureError as err:
                reply["error"] = err.code
            except Exception:
                _LOGGER.exception("HA refused a Home3D grouping command")
                reply["error"] = "registry_rejected"
            if reply.get("error") != "stale_policy" and now < body["expires_at"] <= now + COMMAND_MAX_TTL:
                self.grouping_results[command_id] = [body["expires_at"], reply]
                engine.persist()
            if self._epoch == body["tunnel_epoch"]:
                self.send(reply)

    # --- commands (off while const.ENABLE_CONTROL is False) ----------------------------

    def _wan_session(self, body: dict[str, Any]) -> Session:
        member_id, device_id = body.get("member_id"), body.get("device_id")
        if not isinstance(member_id, str) or not isinstance(device_id, str):
            raise SignatureError("bad_request")
        return Session(member_id, device_id, "wan")

    def _stepup(self, msg: dict[str, Any]) -> None:
        try:
            if not const.ENABLE_CONTROL:
                raise SignatureError("not_allowed")
            if not self._engine.remote_access:
                raise SignatureError("forbidden", "remote access is switched off")
            challenge = self._engine.commands.create_challenge(self._wan_session(msg), msg)
        except SignatureError as err:
            self._error(err.code, msg.get("request_id"))
            return
        self.send(
            {"type": "stepup.challenge", "request_id": msg["request_id"], "challenge": challenge}
        )

    def _execute(self, env: Any) -> None:
        try:
            body = self._open(DOMAIN_COMMAND, env)
        except SignatureError:
            if const.ENABLE_CONTROL:
                raise
            self._error("not_allowed", None)  # nothing verified, so there is no ID to answer to
            return
        if not const.ENABLE_CONTROL:
            self._result(body["command_id"], "not_allowed")
        elif not self._engine.remote_access:
            self._result(body["command_id"], "forbidden")
        elif body["expires_at"] > self._engine.store.clock.now() + COMMAND_MAX_TTL:
            self._result(body["command_id"], "bad_request")
        elif len(self._tasks) >= MAX_INFLIGHT:
            self._result(body["command_id"], "rate_limited")
        else:
            self._spawn(self._run_command(body), self._tasks)

    async def _run_command(self, body: dict[str, Any]) -> None:
        try:
            code = await self._engine.submit(self._wan_session(body), body)
        except SignatureError as err:
            code = err.code
        self._result(body["command_id"], code)

    def _result(self, command_id: str, code: str | None) -> None:
        reply: dict[str, Any] = {"type": "command.result", "command_id": command_id, "ok": not code}
        if code:
            reply["code"] = code
        self.send(reply)


def _history_entities(msg: dict[str, Any]) -> list[str]:
    """Checks the shape of a ``history.query`` and returns its entities without repeats."""
    entity_ids = msg.get("entity_ids")
    if (
        not isinstance(msg.get("request_id"), str)
        or not isinstance(msg.get("member_id"), str)
        or not isinstance(entity_ids, list)
        or not 0 < len(entity_ids) <= HISTORY_MAX_ENTITIES
        or not all(isinstance(e, str) for e in entity_ids)
        or any(type(msg.get(name)) is not int for name in ("start", "end", "max_points"))
        or not 0 <= msg["start"] < msg["end"]
        or msg["max_points"] < 1
    ):
        raise SignatureError("bad_request")
    return list(dict.fromkeys(entity_ids))
