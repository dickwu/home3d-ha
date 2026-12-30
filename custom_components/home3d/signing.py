"""Signing and encoding rules from contract/PROTOCOL.md section 1. No Home Assistant imports."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

DOMAIN_APPROVAL = "home3d.approval.v1"
DOMAIN_LAN_LOGIN = "home3d.lan-login.v1"
DOMAIN_PAIR_CLAIM = "home3d.pair-claim.v1"
DOMAIN_PAIR_PLUGIN = "home3d.pair-plugin.v1"
DOMAIN_LINK_PROOF = "home3d.link-proof.v1"
DOMAIN_LAN_GRANT = "home3d.lan-grant.v1"
DOMAIN_POLICY = "home3d.policy.v1"
DOMAIN_REVOCATIONS = "home3d.revocations.v1"
DOMAIN_COMMAND = "home3d.command.v1"
DOMAIN_AUTOMATION = "home3d.automation.v1"
DOMAIN_GROUPING = "home3d.grouping.v1"
DOMAIN_WATCH = "home3d.watch.v1"
DOMAIN_STEPUP = "home3d.stepup.v1"
DOMAIN_CONTACT = "home3d.contact.v1"
DOMAIN_BACKEND_KEY = "home3d.backend-key.v1"
# The plugin never checks these three; the contract vectors do.
DOMAIN_DEVICE_REGISTER = "home3d.device-register.v1"
DOMAIN_SESSION = "home3d.session.v1"
DOMAIN_REQUEST = "home3d.request.v1"

TLV_FIELDS: dict[str, tuple[str, ...]] = {
    DOMAIN_APPROVAL: (
        "home_id", "link_id", "member_id", "device_id", "command_id",
        "entity_id", "action", "params", "nonce", "expires_at",
    ),
    DOMAIN_LAN_LOGIN: ("link_id", "device_id", "nonce", "spki_sha256"),
    DOMAIN_PAIR_CLAIM: (
        "session_id", "home_id", "link_id", "member_id", "device_id",
        "device_pubkey", "approval_pubkey", "link_pubkey", "spki_sha256",
    ),
    DOMAIN_PAIR_PLUGIN: ("link_id", "link_pubkey", "spki_sha256"),
    DOMAIN_LINK_PROOF: ("link_id", "nonce"),
    DOMAIN_DEVICE_REGISTER: ("challenge_id", "device_pubkey", "approval_pubkey"),
    DOMAIN_SESSION: ("device_id", "nonce"),
    DOMAIN_REQUEST: (
        "scope", "device_id", "method", "path", "body_sha256", "nonce", "expires_at",
    ),
}

_B64U = re.compile(r"[A-Za-z0-9_-]*")


class SignatureError(Exception):
    """Verification failed. ``code`` is a protocol error code."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64u(text: Any) -> bytes:
    if not isinstance(text, str) or not _B64U.fullmatch(text):
        raise SignatureError("bad_request", "not base64url")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, binascii.Error) as err:
        raise SignatureError("bad_request", "not base64url") from err
    if b64u(raw) != text:
        raise SignatureError("bad_request", "non-canonical base64url")
    return raw


def lp(value: bytes | str) -> bytes:
    raw = value.encode("utf-8") if isinstance(value, str) else value
    return len(raw).to_bytes(4, "big") + raw


def _encode_params(params: Any) -> bytes:
    if not isinstance(params, Mapping) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in params.items()
    ):
        raise SignatureError("bad_request", "params must map strings to strings")
    items = sorted((k.encode("utf-8"), v.encode("utf-8")) for k, v in params.items())
    return len(items).to_bytes(4, "big") + b"".join(lp(k) + lp(v) for k, v in items)


def tlv(domain: str, fields: Mapping[str, Any]) -> bytes:
    names = TLV_FIELDS[domain]
    if set(fields) != set(names):
        raise SignatureError("bad_request", "unexpected field set")
    out = [lp(domain)]
    for name in names:
        value = fields[name]
        if name == "params":
            raw = _encode_params(value)
        elif isinstance(value, str):
            raw = value.encode("utf-8")
        elif isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            raw = str(value).encode("ascii")
        else:
            raise SignatureError("bad_request", f"bad type for {name}")
        out.append(lp(name) + lp(raw))
    return b"".join(out)


def parse_message(raw: str) -> dict[str, Any]:
    """One JSON text frame."""
    try:
        msg = json.loads(raw)
    except (ValueError, RecursionError) as err:
        raise SignatureError("bad_request", "not JSON") from err
    if not isinstance(msg, dict) or not isinstance(msg.get("type"), str):
        raise SignatureError("bad_request", "no type")
    return msg


# --- P-256 (deviceKey, approvalKey) -------------------------------------------------

def p256_public(pubkey_b64u: str) -> ec.EllipticCurvePublicKey:
    raw = unb64u(pubkey_b64u)
    if len(raw) != 65 or raw[0] != 4:
        raise SignatureError("bad_key", "want 65-byte uncompressed point")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    except ValueError as err:
        raise SignatureError("bad_key", "point not on curve") from err


def p256_verify(pubkey_b64u: str, message: bytes, sig_b64u: str) -> None:
    key = p256_public(pubkey_b64u)
    raw = unb64u(sig_b64u)
    if len(raw) != 64:
        raise SignatureError("bad_signature", "want 64-byte r||s")
    der = utils.encode_dss_signature(
        int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    )
    try:
        key.verify(der, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as err:
        raise SignatureError("bad_signature") from err


def p256_sign(key: ec.EllipticCurvePrivateKey, message: bytes) -> str:
    r, s = utils.decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
    return b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def verify_approval(
    approval_pubkey: str, expected: Mapping[str, Any], sig: str, now: int
) -> None:
    """``expected`` must be built from the verifier's own state, not from the message."""
    message = tlv(DOMAIN_APPROVAL, expected)
    p256_verify(approval_pubkey, message, sig)
    if now >= int(expected["expires_at"]):
        raise SignatureError("expired")


# --- Ed25519 (link_key, backend signing key) ----------------------------------------

def ed25519_verify(pubkey_b64u: str, message: bytes, sig_b64u: str) -> None:
    raw = unb64u(pubkey_b64u)
    if len(raw) != 32:
        raise SignatureError("bad_key", "want 32-byte Ed25519 key")
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(raw).verify(unb64u(sig_b64u), message)
    except (InvalidSignature, ValueError) as err:
        raise SignatureError("bad_signature") from err


def seal(domain: str, kid: str, key: ed25519.Ed25519PrivateKey, body: Mapping[str, Any]) -> dict[str, str]:
    raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return {"d": domain, "k": kid, "b": b64u(raw), "s": b64u(key.sign(lp(domain) + lp(raw)))}


def open_envelope(domain: str, keys: Mapping[str, str], env: Any) -> dict[str, Any]:
    """Verify an envelope against the EXPECTED domain and a kid→pubkey map, then parse."""
    if not isinstance(env, Mapping) or not all(isinstance(env.get(k), str) for k in "dkbs"):
        raise SignatureError("bad_request", "malformed envelope")
    if env["d"] != domain:
        raise SignatureError("bad_signature", "wrong domain")
    pubkey = keys.get(env["k"])
    if pubkey is None:
        raise SignatureError("bad_key", "unknown kid")
    raw = unb64u(env["b"])
    ed25519_verify(pubkey, lp(domain) + lp(raw), env["s"])
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError) as err:
        raise SignatureError("bad_request", "body is not JSON") from err
    if not isinstance(body, dict):
        raise SignatureError("bad_request", "body is not an object")
    return body


# --- Pairing ------------------------------------------------------------------------

def pair_code_hash(code: str) -> str:
    return b64u(hashlib.sha256(b"home3d.pair-lookup.v1" + code.encode("ascii")).digest())


def pair_mac(code: str, side: str, message: bytes) -> str:
    key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=b"",
        info=f"home3d.pair-mac.v1.{side}".encode("ascii"),
    ).derive(code.encode("ascii"))
    return b64u(hmac.new(key, message, hashlib.sha256).digest())


def pair_mac_ok(code: str, side: str, message: bytes, mac: str) -> bool:
    return hmac.compare_digest(pair_mac(code, side, message), mac)


def approval_key_fingerprint(pubkey_b64u: str) -> str:
    """12 lowercase hex chars of SHA-256 over the raw public key bytes, grouped 4-4-4."""
    digest = hashlib.sha256(unb64u(pubkey_b64u)).hexdigest()[:12]
    return " ".join(digest[i : i + 4] for i in range(0, 12, 4))
