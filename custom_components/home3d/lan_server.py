"""LAN listener: TLS 1.3, pinned self-signed key, bounded in every direction.

Runs entirely on the Home3D worker thread's own event loop.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import socket
import ssl
import time
from typing import TYPE_CHECKING, Any

from aiohttp import WSMsgType, web
from homeassistant.helpers.json import json_dumps

from .const import (
    LAN_MAX_CONNECTIONS,
    LAN_MAX_PRELOGIN,
    LAN_PRELOGIN_TIMEOUT,
    MAX_CONTROL_QUEUE,
    MAX_MESSAGE_BYTES,
)
from .policy import Session
from .signing import SignatureError, b64u, parse_message

if TYPE_CHECKING:
    from .engine import Home3DEngine

_LOGGER = logging.getLogger(__name__)
MAX_INFLIGHT = 8
MAX_SESSIONS_PER_DEVICE = 8


class TokenBucket:
    def __init__(self, rate: float, burst: float) -> None:
        self._rate, self._burst = rate, burst
        self._tokens, self._at = burst, time.monotonic()

    def take(self) -> bool:
        now = time.monotonic()
        self._tokens = min(self._burst, self._tokens + (now - self._at) * self._rate)
        self._at = now
        if self._tokens < 1:
            return False
        self._tokens -= 1
        return True


class LanSession:
    """One logged-in App connection."""

    def __init__(
        self, engine: Home3DEngine, ws: web.WebSocketResponse, session: Session
    ) -> None:
        self._engine = engine
        self._ws = ws
        self.session = session
        self._control: asyncio.Queue[dict[str, Any]] = asyncio.Queue(MAX_CONTROL_QUEUE)
        self._wake = asyncio.Event()
        self._dirty: set[str] = set()  # bounded by the entity count: slow clients coalesce
        self._wanted: frozenset[str] | None = None
        self._subscribed = False
        self._snapshot_due = False
        self._seq = 0
        self._tasks: set[asyncio.Task[None]] = set()
        self._messages = TokenBucket(rate=50, burst=100)
        self._commands = TokenBucket(rate=5, burst=20)
        self._closing = False

    def send(self, msg: dict[str, Any]) -> None:
        try:
            self._control.put_nowait(msg)
        except asyncio.QueueFull:
            self.kick("rate_limited")
            return
        self._wake.set()

    def mark_dirty(self, entity_ids: set[str]) -> None:
        if self._subscribed:
            self._dirty |= entity_ids
            self._wake.set()

    def policy_changed(self) -> None:
        if self._subscribed:
            self._snapshot_due = True
            self._wake.set()

    def kick(self, code: str) -> None:
        if not self._closing:
            self._closing = True
            self._spawn(self._close(code))

    async def _close(self, code: str) -> None:
        try:
            async with asyncio.timeout(2):
                await self._ws.send_str(json_dumps({"type": "error", "code": code}))
                await self._ws.close()
        except (TimeoutError, ConnectionError):
            pass

    def _spawn(self, coro: Any) -> None:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _frame(self) -> str | None:
        visible = self._engine.store.visible(self.session.member_id)
        if self._snapshot_due:
            kind, ids = "snapshot", set(visible)
        else:
            kind, ids = "entities.changed", self._dirty & visible.keys()
        self._snapshot_due = False
        self._dirty = set()
        if self._wanted is not None:
            ids &= self._wanted
        rows = [
            row for entity_id in sorted(ids)
            if (row := self._engine.mirror.row_json(entity_id, visible[entity_id])) is not None
        ]
        if kind != "snapshot" and not rows:
            return None
        self._seq += 1
        return f'{{"type":"{kind}","seq":{self._seq},"states":[{",".join(rows)}]}}'

    async def _writer(self) -> None:
        while True:
            await self._wake.wait()
            self._wake.clear()
            while not self._control.empty():
                await self._ws.send_str(json_dumps(self._control.get_nowait()))
            if (self._snapshot_due or self._dirty) and (frame := self._frame()) is not None:
                await self._ws.send_str(frame)

    async def run(self) -> None:
        writer = asyncio.create_task(self._writer())
        # A dead writer (peer gone) must also end the reader.
        writer.add_done_callback(lambda _t: self._spawn(self._ws.close()))
        try:
            async for frame in self._ws:
                if frame.type is not WSMsgType.TEXT:
                    break
                if not self._messages.take():
                    self.kick("rate_limited")
                    break
                self._handle(frame.data)
        finally:
            writer.cancel()
            await asyncio.gather(writer, return_exceptions=True)

    def _handle(self, raw: str) -> None:
        msg: dict[str, Any] = {}
        try:
            msg = parse_message(raw)
            self._engine.store.check_session(self.session)
            match msg["type"]:
                case "ping":
                    self.send({"type": "pong", "t": msg.get("t")})
                case "subscribe":
                    self._subscribe(msg.get("entities"))
                case "stepup.request":
                    self._limit_commands()
                    challenge = self._engine.commands.create_challenge(self.session, msg)
                    self.send(
                        {"type": "stepup.challenge", "request_id": msg["request_id"],
                         "challenge": challenge}
                    )
                case "command.submit":
                    self._limit_commands()
                    if len(self._tasks) >= MAX_INFLIGHT:
                        raise SignatureError("rate_limited")
                    self._spawn(self._command(msg))
                case _:
                    raise SignatureError("bad_request", "unknown type")
        except SignatureError as err:
            self._refuse(msg, err.code)

    def _limit_commands(self) -> None:
        if not self._commands.take():
            raise SignatureError("rate_limited")

    def _refuse(self, msg: dict[str, Any], code: str) -> None:
        if msg.get("type") == "command.submit":
            reply = {"type": "command.updated", "command_id": msg.get("command_id"),
                     "status": "rejected", "code": code}
        else:
            reply = {"type": "error", "code": code}
            if "request_id" in msg:
                reply["request_id"] = msg["request_id"]
        self.send(reply)

    def _subscribe(self, entities: Any) -> None:
        if entities is not None and not (
            isinstance(entities, list) and all(isinstance(e, str) for e in entities)
        ):
            raise SignatureError("bad_request")
        self._wanted = None if entities is None else frozenset(entities)
        self._subscribed = True
        self._snapshot_due = True
        self._wake.set()

    async def _command(self, msg: dict[str, Any]) -> None:
        try:
            code = await self._engine.submit(self.session, msg)
        except SignatureError as err:
            code = err.code
        if code:
            self._refuse(msg, code)
        else:
            self.send(
                {"type": "command.updated", "command_id": msg["command_id"], "status": "done"}
            )


class LanServer:
    def __init__(self, engine: Home3DEngine, host: str, port: int) -> None:
        self._engine = engine
        self._host, self._port = host, port
        self._sock: socket.socket | None = None
        self._runner: web.AppRunner | None = None
        self._ssl: ssl.SSLContext | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        # transport -> monotonic deadline for logging in; None once logged in
        self._conns: dict[asyncio.BaseTransport, float | None] = {}
        self._handshakes = 0
        self.sessions: set[LanSession] = set()

    @property
    def port(self) -> int:
        assert self._sock is not None
        return self._sock.getsockname()[1]

    async def start(self) -> None:
        self._ssl = self._engine.identity.server_ssl_context()
        app = web.Application(client_max_size=1024)
        app.router.add_get("/lan", self._handle_ws)
        self._runner = web.AppRunner(app, handle_signals=False, access_log=None)
        await self._runner.setup()
        self._sock = socket.create_server((self._host, self._port), backlog=32)
        self._sock.setblocking(False)
        self._tasks = {
            asyncio.create_task(self._accept_loop()), asyncio.create_task(self._sweep_loop()),
        }

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        if self._sock:
            self._sock.close()
        await asyncio.gather(
            *(session._close("closing") for session in list(self.sessions)),
            return_exceptions=True,
        )
        for transport in list(self._conns):
            transport.abort()  # type: ignore[attr-defined]
        if self._runner:
            await self._runner.cleanup()

    # --- connection accounting ----------------------------------------------------

    def _prelogin_count(self) -> int:
        return self._handshakes + sum(d is not None for d in self._conns.values())

    async def _accept_loop(self) -> None:
        loop = asyncio.get_running_loop()
        assert self._sock is not None
        while True:
            try:
                conn, _addr = await loop.sock_accept(self._sock)
            except OSError as err:  # e.g. EMFILE: back off instead of spinning
                _LOGGER.warning("LAN accept failed: %s", err)
                await asyncio.sleep(1)
                continue
            if (
                len(self._conns) + self._handshakes >= LAN_MAX_CONNECTIONS
                or self._prelogin_count() >= LAN_MAX_PRELOGIN
            ):
                conn.close()
                continue
            self._handshakes += 1
            task = asyncio.create_task(self._handshake(conn))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def _handshake(self, conn: socket.socket) -> None:
        deadline = time.monotonic() + LAN_PRELOGIN_TIMEOUT
        assert self._runner is not None and self._runner.server is not None
        try:
            transport, _ = await asyncio.get_running_loop().connect_accepted_socket(
                self._runner.server, conn, ssl=self._ssl,
                ssl_handshake_timeout=LAN_PRELOGIN_TIMEOUT, ssl_shutdown_timeout=2,
            )
            self._conns[transport] = deadline
        except (OSError, ssl.SSLError, TimeoutError) as err:
            _LOGGER.debug("LAN TLS handshake failed: %s", type(err).__name__)
            conn.close()
        finally:
            self._handshakes -= 1

    async def _sweep_loop(self) -> None:
        ticks = 0
        while True:
            await asyncio.sleep(0.25)
            now = time.monotonic()
            for transport, deadline in list(self._conns.items()):
                if transport.is_closing():
                    del self._conns[transport]
                elif deadline is not None and now >= deadline:
                    transport.abort()  # type: ignore[attr-defined]
                    del self._conns[transport]
            ticks += 1
            if ticks % 20 == 0:
                self.recheck_sessions()

    def recheck_sessions(self) -> None:
        """Close sessions whose standing changed: revoked, removed, expired, back online."""
        for session in list(self.sessions):
            try:
                self._engine.store.check_session(session.session)
            except SignatureError as err:
                session.kick(err.code)

    # --- login --------------------------------------------------------------------

    async def _handle_ws(self, request: web.Request) -> web.StreamResponse:
        ws = web.WebSocketResponse(
            max_msg_size=MAX_MESSAGE_BYTES, compress=False, heartbeat=30, timeout=2
        )
        if not ws.can_prepare(request):
            return web.Response(status=404)
        await ws.prepare(request)
        nonce = b64u(secrets.token_bytes(32))
        await ws.send_str(
            json_dumps(
                {"type": "lan.challenge", "link_id": self._engine.identity.link_id, "nonce": nonce}
            )
        )
        try:
            async with asyncio.timeout(LAN_PRELOGIN_TIMEOUT):
                raw = await ws.receive_str()
            session, offline_grace = self._engine.login_lan(parse_message(raw), nonce)
            same = sum(
                s.session.device_id == session.device_id for s in self.sessions
            )
            if same >= MAX_SESSIONS_PER_DEVICE:
                raise SignatureError("rate_limited")
        except SignatureError as err:
            _LOGGER.debug("LAN login refused: %s", err)
            await ws.send_str(json_dumps({"type": "error", "code": err.code}))
            await ws.close()
            return ws
        except (TimeoutError, TypeError, RuntimeError):  # no text frame in time
            await ws.close()
            return ws

        for transport in self._conns:
            if transport is request.transport:
                self._conns[transport] = None
        client = LanSession(self._engine, ws, session)
        self.sessions.add(client)
        try:
            client.send(
                {"type": "hello", "home_id": self._engine.store.home_id,
                 "member_id": session.member_id, "offline_grace": offline_grace}
            )
            await client.run()
        finally:
            self.sessions.discard(client)
        return ws
