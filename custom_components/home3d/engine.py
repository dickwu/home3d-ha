"""The Home3D worker thread: owns every socket and every security decision.

One thread, one event loop, so policy, challenges and sessions need no locks. HA's loop is only
entered to read states, synchronize registries, to query the recorder, for the final state check plus
service call, and to write files.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import Callable
from concurrent.futures import Future
from typing import TYPE_CHECKING, Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import issue_registry as ir

from . import const, history
from .audit import AuditSpool
from .commands import CommandExecutor
from .const import (
    CONF_ALARM_CODES,
    CONF_LAN_HOST,
    CONF_LAN_PORT,
    CONF_REALTIME_URL,
    CONF_SHARE_PRESENCE,
    DEFAULT_LAN_HOST,
    DEFAULT_LAN_PORT,
    DOMAIN,
    LINK_PROBLEMS,
    STATE_FLUSH_INTERVAL,
)
from .events import EventSpool
from .identity import LinkIdentity
from .policy import PolicyStore, Session, TrustedClock
from .signing import DOMAIN_LAN_LOGIN, SignatureError, p256_verify, tlv
from .state_mirror import StateMirror
from .storage import SnapshotFile
from .trust import BackendTrust, load_roots
from .tunnel import TunnelClient

if TYPE_CHECKING:
    from .lan_server import LanServer

_LOGGER = logging.getLogger(__name__)
PERSIST_CONTACT_EVERY = 600
STOP_TIMEOUT = 10


def storage_keys(entry_id: str) -> tuple[str, str, str]:
    """Policy and settings; small link facts that change often; unconfirmed events."""
    return f"{DOMAIN}.{entry_id}", f"{DOMAIN}.{entry_id}.link", f"{DOMAIN}.{entry_id}.events"


class Home3DEngine:
    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        self.hass = hass
        self._entry = entry
        main, link, events = storage_keys(entry.entry_id)
        self._main_file = SnapshotFile(hass, main, lambda: self._async_on_worker(self._main_data))
        self._link_file = SnapshotFile(hass, link, lambda: self._async_on_worker(self._link_data))
        self._events_file = SnapshotFile(
            hass, events, lambda: self._async_on_worker(self.events.as_dict)
        )
        self.identity = LinkIdentity.from_dict(entry.data["identity"])
        raw_codes = entry.options.get(CONF_ALARM_CODES) or {}
        self._alarm_codes: dict[str, str] = {
            k: v for k, v in raw_codes.items() if isinstance(k, str) and isinstance(v, str) and v
        }
        self.mirror = StateMirror(
            hass, self, presence=entry.options.get(CONF_SHARE_PRESENCE, False),
            alarm_code_entities=self._alarm_codes.keys(),
        )
        self.remote_access = True
        self.token: str | None = None
        self.events = EventSpool()
        self.store: PolicyStore
        self.audit: AuditSpool
        self.commands: CommandExecutor
        self.lan: LanServer | None = None
        self.tunnel: TunnelClient
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop: asyncio.Event | None = None
        self._worker_lock = threading.Lock()
        self._worker_open = False
        self._persisted_contact = 0

    # --- HA loop ------------------------------------------------------------------

    async def async_start(self) -> None:
        await self._async_load()
        self.mirror.async_start(self._first_revision, self._saved_groups)
        ready: Future[None] = Future()
        self._thread = threading.Thread(
            target=self._thread_main, args=(ready,), name="home3d", daemon=True
        )
        self._thread.start()
        try:
            await asyncio.wrap_future(ready)
        except BaseException:
            self.mirror.async_stop()
            raise

    async def _async_load(self) -> None:
        data = self._entry.data
        roots = await self.hass.async_add_executor_job(load_roots)
        main = await self._main_file.async_load()
        link = await self._link_file.async_load() or {}
        events = await self._events_file.async_load() or {}

        clock = TrustedClock(link.get("clock_high_water", 0))
        trust = BackendTrust(roots)
        try:
            trust.accept(data["backend_key"], clock.now())
        except SignatureError as err:
            _LOGGER.warning("The backend key from pairing is no longer valid: %s", err)
        self.store = PolicyStore(
            home_id=data["home_id"],
            link_id=self.identity.link_id,
            trust=trust,
            clock=clock,
            last_contact=data["paired_at"],
            approvers={data["owner_device_id"]: dict(data["owner_approver"])},
            floor_lookup=self.mirror.entity_ha_floor,
        )
        if main:
            self.store.load(main["store"])
            try:
                trust.load(main["store"]["trust"], clock.now())
            except SignatureError as err:
                _LOGGER.warning("The stored backend key is no longer valid: %s", err)
        trust.seq = max(trust.seq, link.get("backend_key_seq", -1))
        self.store.last_contact = max(self.store.last_contact, link.get("last_contact", 0))
        # An unreadable file must not turn remote access back on.
        self.remote_access = False if main is None else main.get("remote_access", True)
        self.token = link.get("token")
        self.tunnel = TunnelClient(self, data[CONF_REALTIME_URL])
        self.tunnel.automation.results = (main or {}).get("automation_results", {})
        self.tunnel.grouping_results = (main or {}).get("grouping_results", {})
        # Higher than any earlier revision even if the last save was lost or a backup was restored:
        # there are fewer changes than seconds.
        self._first_revision = max(link.get("revision", 0) + 1, clock.now())
        self._saved_groups = (main or {}).get("groups", {})
        self.mirror.saved_times = (main or {}).get("grouping_times", {})
        self.events = EventSpool(events.get("events", ()))
        self.audit = AuditSpool(self.identity, clock, (main or {}).get("audit"))
        self.commands = CommandExecutor(
            self.hass, self.store, self.mirror, self.identity, data["home_name"], self.audit,
            alarm_codes=self._alarm_codes,
        )

    def record_alarm_code_source_change(self, entity_id: str, code_source: str) -> None:
        """Audit enabling/disabling plugin-stored alarm PIN (never includes the PIN)."""
        self.audit.add("alarm.code_source_changed", True, entity_id=entity_id, code_source=code_source)
        self._main_file.async_schedule(0.0)

    async def async_stop(self) -> None:
        self.mirror.async_stop()
        if self._loop and self._stop and self._thread and self._thread.is_alive():
            self._loop.call_soon_threadsafe(self._stop.set)
            await self.hass.async_add_executor_job(self._thread.join, STOP_TIMEOUT)
        self._async_set_problem(None)
        for file in (self._main_file, self._link_file, self._events_file):
            await file.async_save_logged()

    async def async_set_remote_access(self, enabled: bool) -> None:
        """Returns once the choice is on disk, whatever other saves are under way."""
        self.remote_access = enabled
        self._post(lambda: self.tunnel.remote_access_changed(enabled))
        await self._main_file.async_save()

    @callback
    def async_registry_changed(self) -> None:
        if self._worker_open:  # else: the first login sends it
            self._post(self._registry_changed)
            self._link_file.async_schedule(5)
            self._main_file.async_schedule(5)

    @callback
    def async_event(self, row: dict[str, Any]) -> None:
        if self.remote_access:
            self._post(lambda: self._add_event(row))

    async def _async_store_token(self, token: str) -> None:
        previous, self.token = self.token, token
        try:
            await self._link_file.async_save()
        except BaseException:
            self.token = previous
            raise

    @callback
    def _async_set_problem(self, problem: str | None) -> None:
        for key in LINK_PROBLEMS:
            issue = f"{key}_{self._entry.entry_id}"
            if key != problem:
                ir.async_delete_issue(self.hass, DOMAIN, issue)
                continue
            ir.async_create_issue(
                self.hass, DOMAIN, issue, is_fixable=False,
                severity=ir.IssueSeverity.ERROR, translation_key=key,
                translation_placeholders={"home_name": self._entry.data["home_name"]},
            )

    # --- between the threads --------------------------------------------------------

    def _on_worker(self, func: Callable[[], Any]) -> Future[Any]:
        """Run ``func`` where the state lives: on the worker, or right here once it has ended."""
        future: Future[Any] = Future()

        def run() -> None:
            try:
                future.set_result(func())
            except BaseException as err:
                future.set_exception(err)

        with self._worker_lock:
            if self._worker_open:
                assert self._loop is not None
                self._loop.call_soon_threadsafe(run)
                return future
        run()
        return future

    def _post(self, func: Callable[[], Any]) -> None:
        def log_failure(future: Future[Any]) -> None:
            if (err := future.exception()) is not None:
                _LOGGER.error("Home3D worker failed", exc_info=err)

        self._on_worker(func).add_done_callback(log_failure)

    async def _async_on_worker(self, func: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        return await asyncio.wrap_future(self._on_worker(func))

    def _on_ha(self, func: Callable[..., Any], *args: Any) -> None:
        self.hass.loop.call_soon_threadsafe(func, *args)

    # --- worker thread --------------------------------------------------------------

    def _thread_main(self, ready: Future[None]) -> None:
        try:
            asyncio.run(self._main(ready))
        except Exception as err:
            if not ready.done():
                ready.set_exception(err)
            else:
                _LOGGER.exception("Home3D worker stopped")

    async def _main(self, ready: Future[None]) -> None:
        self._loop = asyncio.get_running_loop()
        self._stop = asyncio.Event()
        data = self._entry.data
        if const.ENABLE_LAN:
            from .lan_server import LanServer  # not even loaded while it is switched off

            self.lan = LanServer(
                self, data.get(CONF_LAN_HOST, DEFAULT_LAN_HOST),
                data.get(CONF_LAN_PORT, DEFAULT_LAN_PORT),
            )
            await self.lan.start()
        self._worker_open = True
        tasks = [
            asyncio.create_task(self.tunnel.run()), asyncio.create_task(self._flush_loop()),
        ]
        ready.set_result(None)
        try:
            await self._stop.wait()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            if self.lan:
                await self.lan.stop()
            with self._worker_lock:
                self._worker_open = False
            await asyncio.sleep(0)  # what was queued before that still runs here

    async def _flush_loop(self) -> None:
        while True:
            await asyncio.sleep(STATE_FLUSH_INTERVAL)
            if dirty := self.mirror.take_dirty():
                for session in self._lan_sessions():
                    session.mark_dirty(dirty)
                self.tunnel.mark_dirty(dirty)

    def _lan_sessions(self) -> set[Any]:
        return self.lan.sessions if self.lan else set()

    def _recheck_lan(self) -> None:
        if self.lan:
            self.lan.recheck_sessions()

    def _registry_changed(self) -> None:
        self.tunnel.registry_changed()
        for session in self._lan_sessions():
            session.policy_changed()

    def _main_data(self) -> dict[str, Any]:
        return {
            "store": self.store.as_dict(),
            "remote_access": self.remote_access,
            "groups": self.mirror.groups,
            "automation_results": self.tunnel.automation.results.copy(),
            "grouping_results": self.tunnel.grouping_results.copy(),
            "grouping_times": self.mirror.registry.field_times(),
            "audit": self.audit.as_dict(),
        }

    def _link_data(self) -> dict[str, Any]:
        return {
            "token": self.token,
            "revision": self.mirror.registry.revision,
            "last_contact": self.store.last_contact,
            "clock_high_water": self.store.clock.now(),
            "backend_key_seq": self.store.trust.seq,
        }

    def persist(self, delay: float = 0) -> None:
        self._on_ha(self._main_file.async_schedule, delay)

    def tunnel_state(self, *, connected: bool) -> None:
        if connected != self.store.connected:
            self._on_ha(self._link_file.async_schedule, 0)
        self.store.connected = connected
        self._recheck_lan()

    async def store_token(self, token: str) -> None:
        """Returns once the token is on disk. A lost connection must not interrupt the write."""
        future = asyncio.run_coroutine_threadsafe(self._async_store_token(token), self.hass.loop)
        await asyncio.shield(asyncio.wrap_future(future))

    def link_problem(self, problem: str | None) -> None:
        """What the admin has to know, one of ``LINK_PROBLEMS``, or None when the link works."""
        self._on_ha(self._async_set_problem, problem)

    def contact(self) -> None:
        self.store.mark_contact()
        if self.store.last_contact - self._persisted_contact >= PERSIST_CONTACT_EVERY:
            self._persisted_contact = self.store.last_contact
            self._on_ha(self._link_file.async_schedule, 0)

    def accept_backend_key(self, env: Any) -> None:
        before = self.store.trust.certificate
        self.store.accept_backend_key(env)
        if self.store.trust.certificate != before:
            self.persist()
            self._on_ha(self._link_file.async_schedule, 0)

    def apply_policy(self, env: Any) -> None:
        try:
            changed = self.store.apply_policy(env)
        finally:
            # Always report the epoch actually in force, also after refusing an older one.
            self.tunnel.send(
                {"type": "policy.applied", "policy_epoch": max(self.store.policy_epoch, 0)}
            )
        if changed:
            self.persist()
            self.tunnel.policy_changed()
            self._recheck_lan()
            for session in self._lan_sessions():
                session.policy_changed()

    def apply_revocations(self, env: Any) -> None:
        if self.store.apply_revocations(env):
            self.persist()
            self._recheck_lan()

    def _add_event(self, row: dict[str, Any]) -> None:
        self.events.add(row)
        self.tunnel.events_added()
        self._on_ha(self._events_file.async_schedule, 1)

    def events_applied(self, event_ids: list[str]) -> None:
        if self.events.applied(event_ids):
            self._on_ha(self._events_file.async_schedule, 30)

    async def query_history(
        self, entity_ids: list[str], start: int, end: int, max_points: int
    ) -> list[dict[str, Any]]:
        return await asyncio.wrap_future(
            asyncio.run_coroutine_threadsafe(
                history.async_query(self.hass, entity_ids, start, end, max_points), self.hass.loop
            )
        )

    def login_lan(self, msg: dict[str, Any], nonce: str) -> tuple[Session, bool]:
        """Raises SignatureError with the refusal code."""
        if msg["type"] != "lan.auth":
            raise SignatureError("bad_request", "expected lan.auth")
        if msg.get("revocations") is not None:
            self.apply_revocations(msg["revocations"])
        grant, offline_grace = self.store.check_lan_grant(msg.get("lan_grant"))
        p256_verify(
            grant["device_pubkey"],
            tlv(
                DOMAIN_LAN_LOGIN,
                {
                    "link_id": self.identity.link_id,
                    "device_id": grant["device_id"],
                    "nonce": nonce,
                    "spki_sha256": self.identity.spki_sha256,
                },
            ),
            msg.get("sig"),
        )
        session = Session(
            grant["member_id"], grant["device_id"], "lan", grant["expires_at"], grant["kind"]
        )
        return session, offline_grace

    async def submit(self, session: Session, msg: dict[str, Any]) -> str | None:
        try:
            return await self.commands.submit(session, msg)
        except SignatureError as err:
            self.audit.add(
                "refused", False, member_id=session.member_id, device_id=session.device_id,
                origin=session.origin, code=err.code, command_id=str(msg.get("command_id"))[:128],
                entity_id=str(msg.get("entity_id"))[:128], action=str(msg.get("action"))[:32],
            )
            raise
        finally:
            self.persist(delay=5)
