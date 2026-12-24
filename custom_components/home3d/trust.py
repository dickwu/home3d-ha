"""Which backend signing key the plugin believes (contract section 1, "Backend key trust")."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .signing import DOMAIN_BACKEND_KEY, SignatureError, open_envelope, unb64u

ROOTS_FILE = Path(__file__).with_name("trust_roots.json")


def load_roots(path: Path | None = None) -> dict[str, str]:
    """kid -> root public key. Blocking. Empty until the key ceremony has been held."""
    roots = json.loads((path or ROOTS_FILE).read_text(encoding="utf-8"))["roots"]
    for pubkey in roots.values():
        if len(unb64u(pubkey)) != 32:
            raise SignatureError("bad_key", "root key")
    return dict(roots)


@dataclass(frozen=True, slots=True)
class BackendKey:
    """The content of a valid certificate."""

    kid: str
    pubkey: str
    seq: int
    not_before: int
    not_after: int

    @classmethod
    def verify(cls, roots: Mapping[str, str], env: Any, now: int) -> BackendKey:
        """Signed by a root this build ships, and inside its validity period."""
        body = open_envelope(DOMAIN_BACKEND_KEY, roots, env)
        kid, pubkey = body.get("kid"), body.get("pubkey")
        numbers = [body.get(name) for name in ("seq", "not_before", "not_after")]
        if not isinstance(kid, str) or not kid or any(type(n) is not int or n < 0 for n in numbers):
            raise SignatureError("bad_request", "malformed backend key certificate")
        if len(unb64u(pubkey)) != 32:
            raise SignatureError("bad_key", "backend key")
        key = cls(kid, pubkey, *numbers)
        if not key.valid_at(now):
            raise SignatureError("expired", "backend key certificate")
        return key

    def valid_at(self, now: int) -> bool:
        return self.not_before <= now < self.not_after


class BackendTrust:
    """Holds the certified key with the highest ``seq`` ever seen. Never trusts on first use."""

    def __init__(self, roots: Mapping[str, str]) -> None:
        self._roots = dict(roots)
        self.key: BackendKey | None = None
        self.seq = -1  # survives a key that can no longer be verified
        self.certificate: dict[str, str] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"seq": self.seq, "certificate": self.certificate}

    def load(self, data: Mapping[str, Any], now: int) -> None:
        """Checks the stored certificate again: this build may have dropped the root that signed it."""
        self.seq = max(self.seq, int(data["seq"]))
        if data["certificate"] is not None:
            self.accept(data["certificate"], now)

    def accept(self, env: Any, now: int) -> bool:
        """True if the signing key itself changed."""
        key, held = BackendKey.verify(self._roots, env, now), self.key
        if key.seq < self.seq:
            raise SignatureError("stale_epoch", "older backend key certificate")
        if held and key.seq == held.seq and (key.kid, key.pubkey) != (held.kid, held.pubkey):
            raise SignatureError("stale_epoch", "another key with the same seq")
        self.key, self.seq, self.certificate = key, key.seq, dict(env)
        return held is not None and held.pubkey != key.pubkey

    def keys(self, now: int) -> dict[str, str]:
        """kid -> public key for ``open_envelope``; empty when nothing valid is held."""
        key = self.key
        if key is None or key.seq < self.seq or not key.valid_at(now):
            return {}
        return {key.kid: key.pubkey}
