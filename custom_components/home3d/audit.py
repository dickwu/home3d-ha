"""Minimal AuditSpool: bounded, hash-chained and signed. Not uploaded while ENABLE_CONTROL is off."""

from __future__ import annotations

import hashlib
import json
from collections import deque
from typing import Any

from .identity import LinkIdentity
from .policy import TrustedClock
from .signing import b64u, lp

DOMAIN_AUDIT = "home3d.audit.v1"
CAPACITY = 1000
SENSITIVE_RESERVE = 200


class AuditSpool:
    def __init__(
        self, identity: LinkIdentity, clock: TrustedClock, data: dict[str, Any] | None = None
    ) -> None:
        data = data or {}
        self._identity = identity
        self._clock = clock
        self.rows: deque[dict[str, Any]] = deque(data.get("rows", []))
        self._seq: int = data.get("seq", 0)
        self._prev: str = data.get("prev", "")
        self.suppressed: int = data.get("suppressed", 0)

    def as_dict(self) -> dict[str, Any]:
        return {
            "rows": list(self.rows), "seq": self._seq, "prev": self._prev,
            "suppressed": self.suppressed,
        }

    @property
    def full(self) -> bool:
        """No room for a sensitive command and its result. Such a command must not start."""
        return len(self.rows) > CAPACITY - 2

    def add(self, kind: str, sensitive: bool, **fields: Any) -> None:
        """Never fails: a row that does not fit is only counted."""
        if len(self.rows) >= CAPACITY - (0 if sensitive else SENSITIVE_RESERVE):
            self.suppressed += 1
            return
        self._seq += 1
        body = {"seq": self._seq, "prev": self._prev, "at": self._clock.now(), "kind": kind, **fields}
        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        self._prev = b64u(hashlib.sha256(raw).digest())
        sig = b64u(self._identity.link_key.sign(lp(DOMAIN_AUDIT) + lp(raw)))
        self.rows.append({"b": b64u(raw), "s": sig})

    def take(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return up to limit queued audit rows without removing them until acknowledged."""
        out: list[dict[str, Any]] = []
        for row in self.rows:
            out.append(row)
            if len(out) >= limit:
                break
        return out

    def ack(self, up_to_seq: int) -> bool:
        """Drop rows whose sequence number is <= up_to_seq."""
        from .signing import unb64u
        removed = False
        while self.rows:
            try:
                body = json.loads(unb64u(self.rows[0]["b"]))
                seq = body.get("seq", 0)
            except Exception:
                self.rows.popleft()
                removed = True
                continue
            if isinstance(seq, int) and seq <= up_to_seq:
                self.rows.popleft()
                removed = True
            else:
                break
        if not self.rows and self.suppressed:
            self.suppressed = 0
            removed = True
        return removed
