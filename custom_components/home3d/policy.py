"""Policy table, revocations, approvers and the offline rules.

Owned by the Home3D worker thread. No Home Assistant imports, no I/O: callers persist ``as_dict()``.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from .const import CLOCK_SKEW, CONTACT_FRESH, ORDINARY_OFFLINE_LIMIT, SENSITIVE_OFFLINE_LIMIT
from .signing import (
    DOMAIN_LAN_GRANT,
    DOMAIN_POLICY,
    DOMAIN_REVOCATIONS,
    SignatureError,
    open_envelope,
    p256_public,
)
from .trust import BackendTrust

LEVELS = {"none": 0, "view": 1, "control": 2, "control_sensitive": 3}
KINDS = ("resident", "panel", "guest")  # of a lan_grant
ADMIN_ROLES = ("owner", "admin")

# Never leaves the plugin, whatever the policy table says.
DENIED_ATTRIBUTES = frozenset(
    {
        "access_token", "entity_picture", "entity_picture_local", "latitude", "longitude",
        "gps_accuracy", "code", "token", "password", "stream_url", "ip_address",
        "mac_address", "ssid", "bssid",
    }
)


class TrustedClock:
    """Wall clock that never runs backwards, across restarts, relative to what we already saw."""

    def __init__(
        self,
        high_water: float = 0.0,
        wall: Callable[[], float] = time.time,
        mono: Callable[[], float] = time.monotonic,
    ) -> None:
        self._wall = wall
        self._mono = mono
        self._base = max(high_water, wall())
        self._base_mono = mono()

    def now(self) -> int:
        wall, mono = self._wall(), self._mono()
        floor = self._base + (mono - self._base_mono)
        if wall > floor:
            self._base, self._base_mono, floor = wall, mono, wall
        return int(floor)

    @property
    def trusted(self) -> bool:
        """False while the wall clock is behind time we have already seen."""
        return self._wall() >= self.now() - CLOCK_SKEW


@dataclass(frozen=True, slots=True)
class Session:
    """An authenticated device, on LAN or named by a backend-signed command."""

    member_id: str
    device_id: str
    origin: str  # "lan" | "wan"
    grant_expires_at: int | None = None
    grant_kind: str | None = None


@dataclass(slots=True)
class PolicyStore:
    home_id: str
    link_id: str
    trust: BackendTrust
    clock: TrustedClock
    last_contact: int
    connected: bool = False
    policy: dict[str, Any] | None = None
    revocation_seq: int = -1
    revoked_devices: set[str] = field(default_factory=set)
    revoked_members: set[str] = field(default_factory=set)
    # device_id -> {"member_id", "approval_pubkey"}; seeded at pairing, never from the backend.
    approvers: dict[str, dict[str, str]] = field(default_factory=dict)
    ordinary: set[str] = field(default_factory=set)
    pinned: set[str] = field(default_factory=set)
    # After a new backend signing key: "policy" and "revocations" until its first one arrives.
    new_baseline: set[str] = field(default_factory=set)
    floor_lookup: Callable[[str], str | None] | None = None
    # entity_id -> attributes that at least one member may see
    shared: dict[str, frozenset[str]] = field(default_factory=dict)

    # --- persistence --------------------------------------------------------------

    def as_dict(self) -> dict[str, Any]:
        return {
            "last_contact": self.last_contact,
            "clock_high_water": self.clock.now(),
            "policy": self.policy,
            "revocation_seq": self.revocation_seq,
            "revoked_devices": sorted(self.revoked_devices),
            "revoked_members": sorted(self.revoked_members),
            "approvers": {k: dict(v) for k, v in self.approvers.items()},
            "ordinary": sorted(self.ordinary),
            "pinned": sorted(self.pinned),
            "new_baseline": sorted(self.new_baseline),
            "trust": self.trust.as_dict(),
        }

    def load(self, data: Mapping[str, Any]) -> None:
        self.last_contact = int(data["last_contact"])
        self.policy = data["policy"]
        self.revocation_seq = int(data["revocation_seq"])
        self.revoked_devices = set(data["revoked_devices"])
        self.revoked_members = set(data["revoked_members"])
        self.approvers = {k: dict(v) for k, v in data["approvers"].items()}
        self.ordinary = set(data["ordinary"])
        self.pinned = set(data["pinned"])
        self.new_baseline = set(data["new_baseline"])
        self._index()

    def _index(self) -> None:
        shared: dict[str, set[str]] = {}
        for member_id in self.policy["members"] if self.policy else ():
            for entity_id, attrs in self.visible(member_id).items():
                shared.setdefault(entity_id, set()).update(attrs)
        self.shared = {entity_id: frozenset(attrs) for entity_id, attrs in shared.items()}

    # --- signed inputs ------------------------------------------------------------

    @property
    def backend_keys(self) -> dict[str, str]:
        return self.trust.keys(self.clock.now())

    def accept_backend_key(self, env: Any) -> None:
        """A new signing key means the old one is over, perhaps because it leaked. What it signed stays
        in force until the new key has signed a replacement, but no longer blocks that replacement."""
        if self.trust.accept(env, self.clock.now()):
            self.new_baseline = {"policy", "revocations"}

    def _open(self, domain: str, env: Any) -> dict[str, Any]:
        body = open_envelope(domain, self.backend_keys, env)
        if body.get("link_id") != self.link_id:
            raise SignatureError("wrong_link")
        if body.get("home_id") != self.home_id:
            raise SignatureError("wrong_home")
        return body

    @property
    def policy_epoch(self) -> int:
        return self.policy["policy_epoch"] if self.policy else -1

    def apply_policy(self, env: Any) -> bool:
        """Install a newer policy. Returns True if it changed; older ones raise stale_policy."""
        body = self._open(DOMAIN_POLICY, env)
        epoch = body.get("policy_epoch")
        members = body.get("members")
        if type(epoch) is not int or epoch < 0 or not _valid_members(members):
            raise SignatureError("bad_request", "malformed policy")
        if "policy" not in self.new_baseline:
            if epoch < self.policy_epoch:
                raise SignatureError("stale_policy")
            if epoch == self.policy_epoch:
                if members != self.policy["members"]:
                    raise SignatureError("stale_policy", "same epoch, different content")
                return False
        self.new_baseline.discard("policy")
        self.policy = {
            "policy_epoch": epoch, "issued_at": body.get("issued_at"), "members": members,
        }
        self._index()
        return True

    def apply_revocations(self, env: Any) -> bool:
        """Merge. The lists only ever grow, so an old or shortened list can never un-revoke."""
        body = self._open(DOMAIN_REVOCATIONS, env)
        seq, devices, members = body.get("seq"), body.get("devices"), body.get("members")
        if type(seq) is not int or not _str_list(devices) or not _str_list(members):
            raise SignatureError("bad_request", "malformed revocations")
        if "revocations" in self.new_baseline:
            self.new_baseline.discard("revocations")
            self.revoked_devices, self.revoked_members = set(devices), set(members)
            self.revocation_seq = seq
            return True
        before = (len(self.revoked_devices), len(self.revoked_members))
        self.revoked_devices |= set(devices)
        self.revoked_members |= set(members)
        self.revocation_seq = max(self.revocation_seq, seq)
        return before != (len(self.revoked_devices), len(self.revoked_members))

    def mark_contact(self) -> None:
        """Only for something fresh that the backend signed."""
        self.last_contact = self.clock.now()

    @property
    def in_contact(self) -> bool:
        """``connected`` alone rests on an unsigned link.ok, so it must not lift offline limits."""
        return self.connected and self.clock.now() - self.last_contact <= CONTACT_FRESH

    # --- who may do what ----------------------------------------------------------

    def member(self, member_id: str) -> dict[str, Any] | None:
        return self.policy["members"].get(member_id) if self.policy else None

    def _floor_ok(self, entity_id: str, row: Mapping[str, Any]) -> bool:
        """v3.2 §3.7 plugin floor check: hide entity if live HA floor disagrees with compiled ha_floor_id,
        unless marked as a cross-floor exception."""
        if self.floor_lookup is None or row.get("exception") or "ha_floor_id" not in row:
            return True
        return self.floor_lookup(entity_id) == row["ha_floor_id"]

    def level(self, member_id: str, entity_id: str) -> int:
        member = self.member(member_id)
        row = member["entities"].get(entity_id) if member else None
        if not row or not self._floor_ok(entity_id, row):
            return 0
        return LEVELS[row["level"]]

    def visible(self, member_id: str) -> dict[str, frozenset[str]]:
        """entity_id -> attributes this member may see."""
        member = self.member(member_id)
        if member is None:
            return {}
        return {
            entity_id: frozenset(row.get("attrs", ())) - DENIED_ATTRIBUTES
            for entity_id, row in member["entities"].items()
            if LEVELS[row["level"]] >= LEVELS["view"] and self._floor_ok(entity_id, row)
        }

    def history_from(self, member_id: str, entity_ids: list[str]) -> int:
        """How far back this member may look. Refuses everything if one entity is not visible."""
        member = self.member(member_id)
        if (
            member is None
            or member_id in self.revoked_members
            or (member["expires_at"] is not None and self.clock.now() >= member["expires_at"])
            or not self.visible(member_id).keys() >= set(entity_ids)
        ):
            raise SignatureError("not_visible")
        return member["history_from"] or 0

    def check_standing(self, member_id: str, device_id: str) -> dict[str, Any]:
        """Not revoked, still a member, membership not over, offline period not over."""
        now = self.clock.now()
        if device_id in self.revoked_devices or member_id in self.revoked_members:
            raise SignatureError("revoked")
        member = self.member(member_id)
        if member is None:
            raise SignatureError("not_member")
        if member["expires_at"] is not None and now >= member["expires_at"]:
            raise SignatureError("expired", "membership")
        if now - self.last_contact > ORDINARY_OFFLINE_LIMIT:
            raise SignatureError("offline_limit")
        return member

    def _check_grant_time(self, expires_at: int, grant_kind: str, member_kind: str) -> bool:
        """Returns True if an EXPIRED grant is being tolerated because we are offline."""
        if self.clock.now() < expires_at:
            return False
        if (
            self.connected
            or grant_kind not in ("resident", "panel")
            or member_kind not in ("resident", "panel")
        ):
            raise SignatureError("expired", "lan_grant")
        return True

    def check_lan_grant(self, env: Any) -> tuple[dict[str, Any], bool]:
        """Returns (grant body, offline_grace). The caller still has to verify the device key."""
        grant = self._open(DOMAIN_LAN_GRANT, env)
        ids = [grant.get(k) for k in ("member_id", "device_id", "device_pubkey")]
        issued_at, expires_at, kind = (grant.get(k) for k in ("issued_at", "expires_at", "kind"))
        if (
            not all(isinstance(v, str) and v for v in ids)
            or type(issued_at) is not int
            or type(expires_at) is not int
            or kind not in KINDS
        ):
            raise SignatureError("bad_request", "malformed grant")
        p256_public(grant["device_pubkey"])
        member = self.check_standing(grant["member_id"], grant["device_id"])
        if issued_at > self.clock.now() + CLOCK_SKEW:
            raise SignatureError("expired", "grant from the future")
        return grant, self._check_grant_time(expires_at, kind, member["kind"])

    def check_session(self, session: Session) -> bool:
        """Re-run on every message and periodically, so revocation reaches open sessions."""
        member = self.check_standing(session.member_id, session.device_id)
        if session.origin != "lan":
            return False
        return self._check_grant_time(
            session.grant_expires_at or 0, session.grant_kind or "guest", member["kind"]
        )

    def check_sensitive_allowed(self, session: Session) -> dict[str, str]:
        """Approver device plus the 24 h offline limit. Returns the approver record."""
        member = self.check_standing(session.member_id, session.device_id)
        if not self.in_contact:
            if (
                not self.clock.trusted
                or self.clock.now() - self.last_contact > SENSITIVE_OFFLINE_LIMIT
            ):
                raise SignatureError("offline_limit")
            if member["role"] not in ADMIN_ROLES:
                raise SignatureError("forbidden", "offline sensitive actions are admin only")
        approver = self.approvers.get(session.device_id)
        if approver is None or approver["member_id"] != session.member_id:
            raise SignatureError("not_approver")
        return approver


def _str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _optional_time(member: dict[str, Any], name: str) -> bool:
    """null or Unix seconds. A missing field is an error: reading it as null would lift a limit."""
    return name in member and (member[name] is None or type(member[name]) is int)


def _valid_members(members: Any) -> bool:
    if not isinstance(members, dict):
        return False
    for member in members.values():
        if (
            not isinstance(member, dict)
            or not isinstance(member.get("role"), str)
            or member.get("kind") not in KINDS
            or not _optional_time(member, "expires_at")
            or not _optional_time(member, "history_from")
            or not isinstance(member.get("entities"), dict)
        ):
            return False
        for row in member["entities"].values():
            if (
                not isinstance(row, dict)
                or row.get("level") not in LEVELS
                or not _str_list(row.get("attrs", []))
                or (
                    "ha_floor_id" in row
                    and row["ha_floor_id"] is not None
                    and not isinstance(row["ha_floor_id"], str)
                )
                or ("exception" in row and not isinstance(row["exception"], bool))
            ):
                return False
    return True
