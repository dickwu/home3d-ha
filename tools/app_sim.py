"""A Python stand-in for the Home3D app: pairing, LAN with pinned TLS 1.3, step-up.

Used by the tests and live_check.py, with throwaway keys. LAN and step-up are off in the released plugin.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import secrets
import ssl
import sys
from pathlib import Path
from typing import Any

import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

# Load the plugin's signing module by path: importing the package would pull in Home Assistant.
_PATH = Path(__file__).resolve().parents[1] / "custom_components/home3d/signing.py"
_SPEC = importlib.util.spec_from_file_location("home3d_signing", _PATH)
signing = importlib.util.module_from_spec(_SPEC)
sys.modules["home3d_signing"] = signing
_SPEC.loader.exec_module(signing)

USER_AGENT = "Home3D-AppSim/0.1.0"


class Refused(Exception):
    """The peer answered with an error code."""

    def __init__(self, code: str, msg: dict[str, Any] | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.msg = msg


class PinMismatch(Exception):
    """The TLS key is not the pinned one."""


def new_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def x963(key: ec.EllipticCurvePrivateKey) -> str:
    return signing.b64u(
        key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
    )


class App:
    """One device of one member in one home."""

    def __init__(self, home_id: str, member_id: str, device_id: str, access_token: str = "") -> None:
        self.home_id, self.member_id, self.device_id = home_id, member_id, device_id
        self.access_token = access_token
        self.device_key, self.approval_key = new_key(), new_key()
        self.link_id = self.link_pubkey = self.spki_sha256 = ""
        self.lan_grant: dict[str, str] | None = None

    # --- REST ----------------------------------------------------------------------

    async def _post(self, http: aiohttp.ClientSession, url: str, body: dict[str, Any]) -> dict[str, Any]:
        headers = {"User-Agent": USER_AGENT, "Authorization": f"Bearer {self.access_token}"}
        async with http.post(url, json=body, headers=headers) as response:
            text = await response.text()
            if response.status not in (200, 201):
                raise Refused(f"http_{response.status}", {"body": text[:300]})
            return json.loads(text) if text else {}

    async def pair(self, http: aiohttp.ClientSession, backend: str, qr_text: str) -> None:
        """Check the plugin's MAC with the code, then sign the claim."""
        code = qr_text.removeprefix("HOME3D1:").strip()
        found = await self._post(
            http, f"{backend}/v1/pairing/lookup", {"code_hash": signing.pair_code_hash(code)}
        )
        plugin = {k: found[k] for k in ("link_id", "link_pubkey", "spki_sha256")}
        if not signing.pair_mac_ok(
            code, "plugin", signing.tlv(signing.DOMAIN_PAIR_PLUGIN, plugin), found["plugin_mac"]
        ):
            raise Refused("bad_signature", {"detail": "plugin_mac: the backend swapped the key"})
        claim = {
            "session_id": found["session_id"], "home_id": self.home_id, **plugin,
            "member_id": self.member_id, "device_id": self.device_id,
            "device_pubkey": x963(self.device_key), "approval_pubkey": x963(self.approval_key),
        }
        message = signing.tlv(signing.DOMAIN_PAIR_CLAIM, claim)
        await self._post(
            http, f"{backend}/v1/homes/{self.home_id}/link/claim",
            {
                "session_id": claim["session_id"], "member_id": self.member_id,
                "device_id": self.device_id, "device_pubkey": claim["device_pubkey"],
                "approval_pubkey": claim["approval_pubkey"],
                "sig": signing.p256_sign(self.approval_key, message),
                "app_mac": signing.pair_mac(code, "app", message),
            },
        )
        self.link_id, self.link_pubkey = plugin["link_id"], plugin["link_pubkey"]
        self.spki_sha256 = plugin["spki_sha256"]

    # --- connections ------------------------------------------------------------------

    async def connect_lan(
        self,
        http: aiohttp.ClientSession,
        host: str,
        port: int,
        *,
        grant: dict[str, str] | None = None,
        revocations: dict[str, str] | None = None,
        tls: ssl.SSLContext | None = None,
        sign_with: ec.EllipticCurvePrivateKey | None = None,
        login_overrides: dict[str, str] | None = None,
    ) -> Connection:
        ws = await http.ws_connect(f"wss://{host}:{port}/lan", ssl=tls or lan_tls_context())
        conn = Connection(self, ws)
        try:
            der = ws.get_extra_info("ssl_object").getpeercert(binary_form=True)
            spki = x509.load_der_x509_certificate(der).public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            conn.tls_version = ws.get_extra_info("ssl_object").version()
            if signing.b64u(hashlib.sha256(spki).digest()) != self.spki_sha256:
                raise PinMismatch
            challenge = await conn.wait("lan.challenge")
            if challenge["link_id"] != self.link_id:
                raise Refused("wrong_link")
            fields = {
                "link_id": self.link_id, "device_id": self.device_id,
                "nonce": challenge["nonce"], "spki_sha256": self.spki_sha256,
            } | (login_overrides or {})
            message = signing.tlv(signing.DOMAIN_LAN_LOGIN, fields)
            auth = {
                "type": "lan.auth", "lan_grant": grant or self.lan_grant,
                "sig": signing.p256_sign(sign_with or self.device_key, message),
            }
            if revocations:
                auth["revocations"] = revocations
            await conn.send(auth)
            conn.hello = await conn.wait("hello")
        except BaseException:
            await ws.close()
            raise
        return conn


def lan_tls_context() -> ssl.SSLContext:
    """No CA and no hostname: the pin check right after the handshake is the authentication."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context


class Connection:
    """A logged-in connection."""

    def __init__(self, app: App, ws: aiohttp.ClientWebSocketResponse) -> None:
        self.app, self.ws = app, ws
        self.hello: dict[str, Any] = {}
        self.tls_version = ""
        self.inbox: list[dict[str, Any]] = []

    async def send(self, msg: dict[str, Any]) -> None:
        await self.ws.send_str(json.dumps(msg))

    async def recv(self, timeout: float = 20) -> dict[str, Any]:
        frame = await self.ws.receive(timeout=timeout)
        if frame.type is not aiohttp.WSMsgType.TEXT:
            raise ConnectionError(f"closed: {frame.type.name}")
        return json.loads(frame.data)

    async def wait(self, kind: str, timeout: float = 20, **match: Any) -> dict[str, Any]:
        """First message of this type; an ``error`` that could be the answer raises Refused."""

        def fits(msg: dict[str, Any]) -> bool:
            return msg["type"] == kind and all(msg.get(k) == v for k, v in match.items())

        for index, msg in enumerate(self.inbox):
            if fits(msg):
                return self.inbox.pop(index)
        async with asyncio.timeout(timeout):
            while True:
                msg = await self.recv(timeout)
                if fits(msg):
                    return msg
                if msg["type"] == "error" and msg.get("request_id") == match.get("request_id"):
                    raise Refused(msg["code"], msg)
                self.inbox.append(msg)

    async def subscribe(self, entities: list[str] | None = None) -> dict[str, Any]:
        await self.send({"type": "subscribe", "entities": entities})
        return await self.wait("snapshot")

    async def submit(
        self, entity_id: str, action: str, params: dict[str, str] | None = None,
        *, command_id: str | None = None, approval: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        command_id = command_id or "cmd_" + secrets.token_hex(8)
        msg = {"type": "command.submit", "command_id": command_id, "entity_id": entity_id,
               "action": action, "params": params or {}}
        if approval:
            msg["approval"] = approval
        await self.send(msg)
        return await self.wait("command.updated", command_id=command_id)

    async def stepup(
        self, entity_id: str, action: str, params: dict[str, str] | None = None,
        *, command_id: str | None = None,
    ) -> dict[str, Any]:
        """Returns the plugin-signed confirmation content after verifying it."""
        request_id = "req_" + secrets.token_hex(8)  # only for routing the answer, not signed
        command_id = command_id or "cmd_" + secrets.token_hex(8)
        await self.send(
            {"type": "stepup.request", "request_id": request_id,
             "command_id": command_id,
             "entity_id": entity_id, "action": action, "params": params or {}}
        )
        reply = await self.wait("stepup.challenge", request_id=request_id)
        body = signing.open_envelope(
            signing.DOMAIN_STEPUP, {"link": self.app.link_pubkey}, reply["challenge"]
        )
        expected = {
            "command_id": command_id, "home_id": self.app.home_id, "link_id": self.app.link_id,
            "member_id": self.app.member_id, "device_id": self.app.device_id,
            "entity_id": entity_id, "action": action, "params": params or {},
        }
        if any(body[k] != v for k, v in expected.items()):
            raise Refused("bad_signature", {"detail": "challenge is not for this tap"})
        return body

    def approve(self, body: dict[str, Any], **overrides: Any) -> dict[str, Any]:
        """What Face ID + approvalKey does on the phone."""
        fields = {k: body[k] for k in signing.TLV_FIELDS[signing.DOMAIN_APPROVAL]} | overrides
        message = signing.tlv(signing.DOMAIN_APPROVAL, fields)
        return {"nonce": body["nonce"], "expires_at": body["expires_at"],
                "sig": signing.p256_sign(self.app.approval_key, message)}

    async def approved(
        self, entity_id: str, action: str, params: dict[str, str] | None = None
    ) -> dict[str, Any]:
        body = await self.stepup(entity_id, action, params)
        return await self.submit(
            entity_id, action, params, command_id=body["command_id"], approval=self.approve(body)
        )

    async def close(self) -> None:
        await self.ws.close()
