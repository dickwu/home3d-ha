"""A small stand-in for the Home3D backend: pairing REST plus the plugin side of the tunnel.

Used by the tests and by live_check.py. Binds 127.0.0.1 only. Its keys are made at start and never saved.
Every frame from the plugin is checked against contract/messages.schema.json.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import time
from pathlib import Path
from typing import Any

from aiohttp import WSMsgType, web
from app_sim import signing
from cryptography.hazmat.primitives.asymmetric import ed25519
from jsonschema import Draft202012Validator

KID = "backend-1"
CONTACT = signing.DOMAIN_CONTACT
DAY = 86_400
SCHEMA = json.loads(
    (Path(__file__).resolve().parents[1] / "contract/messages.schema.json").read_text()
)
Key = ed25519.Ed25519PrivateKey


def frame_validator(direction: str) -> Draft202012Validator:
    return Draft202012Validator({"$defs": SCHEMA["$defs"], "$ref": f"#/$defs/{direction}"})


def public(key: Key) -> str:
    return signing.b64u(key.public_key().public_bytes_raw())


class MockBackend:
    def __init__(self, home_id: str = "home_a", home_name: str = "Lake House") -> None:
        self.key = Key.generate()
        self.root = Key.generate()
        self.roots = {"root-online": public(self.root), "root-offline": public(Key.generate())}
        self.kid = KID
        self.certificate = self.certify(1)
        self.home_id, self.home_name = home_id, home_name
        self.link_id = self.link_pubkey = ""
        self.sessions: dict[str, dict[str, Any]] = {}  # code_hash -> pairing session
        self.refuse = False  # simulate an unreachable backend
        self.epoch = 0
        self.on_connect: list[dict[str, Any]] = []
        self.inbox: list[dict[str, Any]] = []
        self._news = asyncio.Condition()
        self.ws: web.WebSocketResponse | None = None
        self.user_agents: list[str] = []
        self._runner: web.AppRunner | None = None
        self.port = 0
        self.ack_mode = "good"  # or one way for a gateway to get the signed contact wrong
        self.last_ack: dict[str, str] | None = None
        self.largest_frame = 0
        self.pairing_error = ""
        self.remote_access: list[Any] = []  # what each health said
        self.auto_policy_for = ""  # member who gets every registered entity (local runs)
        self.invalid: list[str] = []  # frames that break the contract
        self._validator = frame_validator("tunnel_out")
        self.ack_registry = self.ack_events = True
        self.revision = 0  # of the last registry.sync
        # Anti-clone state of the link
        self.token: str | None = None
        self.pending_token: str | None = None
        self.frozen = False
        self.lose_token_stored = False  # the connection breaks before the confirmation arrives
        self.proofs: list[dict[str, Any]] = []

    # --- lifecycle -----------------------------------------------------------------

    async def start(self, port: int = 0) -> None:
        app = web.Application()
        app.router.add_get("/tunnel", self._tunnel)
        app.router.add_post("/v1/plugin/pairing-sessions", self._open_session)
        app.router.add_get("/v1/plugin/pairing-sessions/{sid}", self._get_session)
        app.router.add_post("/v1/pairing/lookup", self._lookup)
        app.router.add_post("/v1/homes/{home}/link/claim", self._claim)
        self._runner = web.AppRunner(app, shutdown_timeout=0.2)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", port)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        self.refuse = True
        if self.ws:
            await self.ws.close()
        if self._runner:
            await self._runner.cleanup()

    @property
    def http_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def ws_url(self) -> str:
        return f"ws://127.0.0.1:{self.port}"

    # --- signed things ---------------------------------------------------------------

    def env(self, domain: str, body: dict[str, Any], key: Any = None) -> dict[str, str]:
        return signing.seal(domain, self.kid, key or self.key, body)

    def certify(self, seq: int, *, key: Key | None = None, kid: str | None = None,
                root: Key | None = None, root_kid: str = "root-online", **over: Any) -> dict[str, str]:
        """A ``home3d.backend-key.v1`` certificate for ``key`` (default: the current signing key)."""
        now = int(time.time())
        body = {"kid": kid or self.kid, "pubkey": public(key or self.key), "seq": seq,
                "not_before": now - DAY, "not_after": now + 365 * DAY}
        return signing.seal(signing.DOMAIN_BACKEND_KEY, root_kid, root or self.root, body | over)

    def policy(self, epoch: int, members: dict[str, Any], **over: Any) -> dict[str, str]:
        body = {"home_id": self.home_id, "link_id": self.link_id, "policy_epoch": epoch,
                "issued_at": int(time.time()), "members": members}
        return self.env(signing.DOMAIN_POLICY, body | over)

    def revocations(self, seq: int, devices: list[str], members: list[str], **over: Any) -> dict[str, str]:
        body = {"home_id": self.home_id, "link_id": self.link_id, "seq": seq, "devices": devices,
                "members": members}
        return self.env(signing.DOMAIN_REVOCATIONS, body | over)

    def grant(self, member_id: str, device_id: str, device_pubkey: str, kind: str = "resident",
              age: int = 0, ttl: int = 86_400, key: Any = None, **over: Any) -> dict[str, str]:
        issued = int(time.time()) - age
        body = {"home_id": self.home_id, "link_id": self.link_id, "member_id": member_id,
                "device_id": device_id, "device_pubkey": device_pubkey, "kind": kind,
                "issued_at": issued, "expires_at": issued + ttl}
        return self.env(signing.DOMAIN_LAN_GRANT, body | over, key)

    def command(self, member_id: str, device_id: str, entity_id: str, action: str,
                params: dict[str, str] | None = None, *, approval: Any = None, key: Any = None,
                ttl: int = 30, **over: Any) -> dict[str, str]:
        body = {"link_id": self.link_id, "tunnel_epoch": self.epoch,
                "command_id": "cmd_" + secrets.token_hex(8), "member_id": member_id,
                "device_id": device_id, "entity_id": entity_id, "action": action,
                "params": params or {}, "expires_at": int(time.time()) + ttl}
        if approval:
            body["approval"] = approval
        return self.env(signing.DOMAIN_COMMAND, body | over, key)

    def watch(self, entities: list[str], ttl: int = 60, **over: Any) -> dict[str, str]:
        body = {"link_id": self.link_id, "tunnel_epoch": self.epoch,
                "command_id": "watch_" + secrets.token_hex(8), "expires_at": int(time.time()) + ttl,
                "entities": entities}
        return self.env(signing.DOMAIN_WATCH, body | over)

    def health_ack(self, msg: dict[str, Any]) -> dict[str, Any]:
        """``home3d.contact.v1`` proves that the backend saw this very ``health`` message."""
        body = {"link_id": self.link_id, "nonce": msg.get("nonce"), "tunnel_epoch": self.epoch}
        good, previous = self.env(CONTACT, body), self.last_ack
        self.last_ack = good
        ack = {
            "good": good,
            "unsigned": None,
            "replayed": previous,
            "forged": self.env(CONTACT, body, ed25519.Ed25519PrivateKey.generate()),
            "other-nonce": self.env(CONTACT, body | {"nonce": "A" * 22}),
            "old-epoch": self.env(CONTACT, body | {"tunnel_epoch": self.epoch - 1}),
            "other-link": self.env(CONTACT, body | {"link_id": "link_other"}),
            "other-domain": self.env(signing.DOMAIN_WATCH, body),
        }[self.ack_mode]
        return {"type": "health.ack", "t": msg["t"], "ack": ack}

    # --- tunnel -----------------------------------------------------------------------

    async def _tunnel(self, request: web.Request) -> web.StreamResponse:
        if self.refuse:
            return web.Response(status=503)
        self.user_agents.append(request.headers.get("User-Agent", ""))
        ws = web.WebSocketResponse(max_msg_size=8 * 1024 * 1024)
        await ws.prepare(request)
        nonce = signing.b64u(secrets.token_bytes(32))
        await ws.send_json({"type": "link.challenge", "nonce": nonce})
        proof = await ws.receive_json()
        self._check(proof)
        self.proofs.append(proof)
        if (code := self._refusal(proof, nonce)) is not None:
            await ws.send_json({"type": "error", "code": code})
            await ws.close()
            return ws
        self.epoch += 1
        old, self.ws = self.ws, ws
        if old is not None and not old.closed:
            await old.close()
        self.pending_token = signing.b64u(secrets.token_bytes(24))
        await ws.send_json({"type": "link.ok", "home_id": self.home_id, "tunnel_epoch": self.epoch,
                            "next_token": self.pending_token})
        if self.lose_token_stored:
            await ws.receive()
            await ws.close()
            return ws
        await ws.send_json({"type": "trust.push", "backend_key": self.certificate})
        for msg in self.on_connect:
            await ws.send_json(msg)
        async for frame in ws:
            if frame.type is not WSMsgType.TEXT:
                break
            self.largest_frame = max(self.largest_frame, len(frame.data.encode()))
            msg = json.loads(frame.data)
            self._check(msg)
            await self._answer(ws, msg)
            async with self._news:
                self.inbox.append(msg)
                self._news.notify_all()
        return ws

    def _check(self, msg: dict[str, Any]) -> None:
        if error := next(iter(self._validator.iter_errors(msg)), None):
            self.invalid.append(f"{msg.get('type')}: {error.message[:300]}")

    def _refusal(self, proof: dict[str, Any], nonce: str) -> str | None:
        message = signing.tlv(
            signing.DOMAIN_LINK_PROOF, {"link_id": proof["link_id"], "nonce": nonce}
        )
        if proof["link_id"] != self.link_id:
            return "wrong_link"
        try:
            signing.ed25519_verify(self.link_pubkey, message, proof["sig"])
        except signing.SignatureError as err:
            return err.code
        accepted = {self.token} | ({self.pending_token} if self.pending_token else set())
        if self.frozen or proof["token"] not in accepted:
            self.frozen = True
            return "link_frozen"
        self.token = proof["token"]
        return None

    def unfreeze(self) -> None:
        """What the owner does in the app: the next login may show any token."""
        self.frozen = False
        self.token, self.pending_token = self.proofs[-1]["token"], None

    async def _answer(self, ws: web.WebSocketResponse, msg: dict[str, Any]) -> None:
        match msg["type"]:
            case "health":
                self.remote_access.append(msg.get("remote_access", True))
                if type(self.remote_access[-1]) is not bool:
                    self.invalid.append("health: remote_access is not a boolean")
                await ws.send_json(self.health_ack(msg))
            case "link.token_stored":
                digest = hashlib.sha256((self.pending_token or "").encode()).digest()
                if msg["token_sha256"] == signing.b64u(digest):
                    self.token, self.pending_token = self.pending_token, None
            case "registry.sync":
                self.revision = msg["revision"]
                if self.ack_registry:
                    await ws.send_json({"type": "registry.applied", "revision": msg["revision"]})
                if self.auto_policy_for:
                    await ws.send_json({"type": "policy.push", "policy": self._full_policy(msg)})
            case "event.batch" if self.ack_events:
                ids = [event["event_id"] for event in msg["events"]]
                await ws.send_json({"type": "event.applied", "event_ids": ids})

    async def send(self, msg: dict[str, Any]) -> None:
        assert self.ws is not None
        await self.ws.send_json(msg)

    async def wait(self, kind: str, timeout: float = 10, **match: Any) -> dict[str, Any]:
        def pick() -> dict[str, Any] | None:
            for index, msg in enumerate(self.inbox):
                if msg["type"] == kind and all(msg.get(k) == v for k, v in match.items()):
                    return self.inbox.pop(index)
            return None

        async with asyncio.timeout(timeout), self._news:
            while (msg := pick()) is None:
                await self._news.wait()
            return msg

    async def execute(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        envelope = self.command(*args, **kwargs)
        command_id = json.loads(signing.unb64u(envelope["b"]))["command_id"]
        await self.send({"type": "command.execute", "command": envelope})
        return await self.wait("command.result", command_id=command_id)

    def _full_policy(self, registry: dict[str, Any]) -> dict[str, str]:
        attrs = ["brightness", "temperature", "current_temperature", "device_class",
                 "unit_of_measurement", "friendly_name"]
        table = {e["entity_id"]: {"level": "control_sensitive", "attrs": attrs}
                 for e in registry["entities"]}
        member = {"role": "owner", "kind": "resident", "expires_at": None, "history_from": None,
                  "entities": table}
        return self.policy(int(time.time()), {self.auto_policy_for: member})

    # --- pairing REST --------------------------------------------------------------------

    async def _open_session(self, request: web.Request) -> web.Response:
        body = await request.json()
        if self.pairing_error:
            return web.json_response({"message": self.pairing_error}, status=429)
        if any(s["link_id"] == body["link_id"] for s in self.sessions.values()):
            return web.json_response({"message": "replayed"}, status=409)
        body["session_id"] = "pair_" + secrets.token_hex(8)
        self.sessions[body["code_hash"]] = body
        return web.json_response(
            {"session_id": body["session_id"], "expires_at": int(time.time()) + 600}, status=201
        )

    async def _get_session(self, request: web.Request) -> web.Response:
        for session in self.sessions.values():
            if session["session_id"] == request.match_info["sid"]:
                reply = {"status": "pending", "backend_key": self.certificate}
                if session.get("expired"):
                    reply["status"] = "expired"
                if "claim" in session:  # also after the 10 minutes, like the real one
                    reply |= {"status": "claimed", "claim": session["claim"]}
                return web.json_response(reply)
        return web.json_response({"message": "not_found"}, status=404)

    async def _lookup(self, request: web.Request) -> web.Response:
        session = self.sessions.get((await request.json())["code_hash"])
        if session is None:
            return web.json_response({"message": "not_found"}, status=404)
        names = ("session_id", "link_id", "link_pubkey", "spki_sha256", "plugin_mac")
        return web.json_response({n: session[n] for n in names})

    async def _claim(self, request: web.Request) -> web.Response:
        body = await request.json()
        session_id = body.pop("session_id")
        for session in self.sessions.values():
            if session["session_id"] == session_id:
                session["claim"] = body | {
                    "home_id": request.match_info["home"], "home_name": self.home_name,
                    "owner_name": "Test Owner",
                }
                self.link_id, self.link_pubkey = session["link_id"], session["link_pubkey"]
                return web.json_response({"link_id": self.link_id})
        return web.json_response({"message": "not_found"}, status=404)
