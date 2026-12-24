"""Pairing with the backend as an untrusted messenger (contract section 4)."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import aiohttp

from .const import USER_AGENT, VERSION
from .identity import LinkIdentity
from .signing import (
    DOMAIN_PAIR_CLAIM,
    DOMAIN_PAIR_PLUGIN,
    SignatureError,
    p256_public,
    p256_verify,
    pair_code_hash,
    pair_mac,
    pair_mac_ok,
    tlv,
)
from .trust import BackendKey

TIMEOUT = aiohttp.ClientTimeout(total=15)
MAX_BODY = 64 * 1024


class BackendError(Exception):
    """The backend could not be reached or refused. ``code`` is its error code, if it gave one."""

    def __init__(self, detail: str, code: str = "", status: int = 0) -> None:
        super().__init__(detail)
        self.code = code
        self.status = status


class SessionExpired(Exception):
    """The backend no longer knows the code. Only the backend can tell: a claim may have come just in time."""


@dataclass(frozen=True, slots=True)
class Claim:
    home_id: str
    home_name: str
    owner_name: str
    member_id: str
    device_id: str
    approval_pubkey: str
    backend_key: dict[str, str]  # the certificate


def check_backend_url(url: str) -> str:
    parts = urlsplit(url)
    local = parts.hostname in ("127.0.0.1", "::1", "localhost")
    if parts.scheme != "https" and not (parts.scheme == "http" and local):
        raise ValueError("backend URL must be https://")
    return url.rstrip("/")


async def _request(
    http: aiohttp.ClientSession, method: str, url: str, body: dict[str, Any] | None = None
) -> dict[str, Any]:
    try:
        async with http.request(
            method, url, json=body, timeout=TIMEOUT, headers={"User-Agent": USER_AGENT},
            allow_redirects=False,
        ) as response:
            raw = bytearray()
            async for chunk in response.content.iter_chunked(8192):
                raw += chunk
                if len(raw) > MAX_BODY:
                    raise BackendError("response too large")
    except (aiohttp.ClientError, TimeoutError) as err:
        raise BackendError(type(err).__name__) from err
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        data = None
    if response.status not in (200, 201):
        code = data.get("message") if isinstance(data, dict) else None
        raise BackendError(
            f"HTTP {response.status}", code if isinstance(code, str) else "", response.status
        )
    if not isinstance(data, dict):
        raise BackendError("unexpected response")
    return data


async def open_session(
    http: aiohttp.ClientSession, backend_url: str, identity: LinkIdentity, code: str
) -> str:
    """Only the hash of the code, public keys and a MAC keyed by the code leave the plugin."""
    fields = {
        "link_id": identity.link_id,
        "link_pubkey": identity.link_pubkey,
        "spki_sha256": identity.spki_sha256,
    }
    data = await _request(
        http, "POST", f"{backend_url}/v1/plugin/pairing-sessions",
        {
            "code_hash": pair_code_hash(code),
            **fields,
            "plugin_mac": pair_mac(code, "plugin", tlv(DOMAIN_PAIR_PLUGIN, fields)),
            "version": VERSION,
        },
    )
    session_id = data.get("session_id")
    if not isinstance(session_id, str) or not session_id.replace("_", "").replace("-", "").isalnum():
        raise BackendError("no session_id")
    return session_id


async def poll_claim(
    http: aiohttp.ClientSession, backend_url: str, identity: LinkIdentity, code: str, session_id: str,
    roots: Mapping[str, str],
) -> Claim | None:
    """None while pending. SessionExpired if a new code is needed. SignatureError if the claim was not
    made by someone holding the code, or if the backend can't show a signing key certified by one of
    ``roots``."""
    try:
        data = await _request(http, "GET", f"{backend_url}/v1/plugin/pairing-sessions/{session_id}")
    except BackendError as err:
        if err.status == 404 or err.code == "expired":
            raise SessionExpired from err
        raise
    status = data.get("status")
    if status == "pending":
        return None
    if status == "expired":
        raise SessionExpired
    if status != "claimed":
        raise BackendError("unexpected pairing status")
    return verify_claim(data, identity, code, session_id, roots)


def verify_claim(
    data: dict[str, Any], identity: LinkIdentity, code: str, session_id: str,
    roots: Mapping[str, str],
) -> Claim:
    claim = data.get("claim")
    names = ("home_id", "home_name", "owner_name", "member_id", "device_id", "device_pubkey",
             "approval_pubkey", "sig", "app_mac")
    if not isinstance(claim, dict) or not all(isinstance(claim.get(n), str) for n in names):
        raise SignatureError("bad_request", "claim")
    message = tlv(
        DOMAIN_PAIR_CLAIM,
        {
            "session_id": session_id,
            "home_id": claim["home_id"],
            "link_id": identity.link_id,
            "member_id": claim["member_id"],
            "device_id": claim["device_id"],
            "device_pubkey": claim["device_pubkey"],
            "approval_pubkey": claim["approval_pubkey"],
            "link_pubkey": identity.link_pubkey,
            "spki_sha256": identity.spki_sha256,
        },
    )
    if not claim["app_mac"].isascii() or not pair_mac_ok(code, "app", message, claim["app_mac"]):
        raise SignatureError("bad_signature", "app_mac")
    p256_public(claim["device_pubkey"])
    p256_verify(claim["approval_pubkey"], message, claim["sig"])
    certificate = data.get("backend_key")
    try:
        BackendKey.verify(roots, certificate, int(time.time()))
    except SignatureError as err:
        raise SignatureError("bad_key", f"backend key certificate: {err}") from err
    return Claim(
        claim["home_id"], claim["home_name"][:80], claim["owner_name"][:80], claim["member_id"],
        claim["device_id"], claim["approval_pubkey"], dict(certificate),
    )
