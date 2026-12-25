"""The event log: lock, door, motion and alarm changes are reported even when nobody is watching."""

from __future__ import annotations

import logging
import secrets
from collections.abc import Iterable, Mapping
from typing import Any

from homeassistant.core import CoreState, HomeAssistant, State, callback

from .const import EVENT_BATCH, MAX_EVENTS

_LOGGER = logging.getLogger(__name__)
NO_STATE = frozenset({"unavailable", "unknown"})
# domain -> device classes that are logged; None = all entities of the domain
LOGGED: dict[str, frozenset[str] | None] = {
    "alarm_control_panel": None,
    "lock": None,
    "cover": frozenset({"garage", "gate", "door"}),
    "binary_sensor": frozenset(
        {"door", "garage_door", "opening", "lock", "motion", "occupancy", "smoke", "gas",
         "moisture", "problem"}
    ),
}


CRITICAL_BINARY_CLASSES = frozenset({"smoke", "gas", "carbon_monoxide", "moisture"})


def event_severity(domain: str, state: str, device_class: str | None = None) -> str:
    if domain == "alarm_control_panel":
        if state == "triggered":
            return "critical"
        if state == "pending":
            return "high"
    if domain == "binary_sensor" and state == "on" and device_class in CRITICAL_BINARY_CLASSES:
        return "critical"
    return "normal"


def is_logged(domain: str, device_class: str | None) -> bool:
    return domain in LOGGED and ((classes := LOGGED[domain]) is None or device_class in classes)


class EventDetector:
    """Runs on HA's loop. Compares with the last REAL state, so that an entity that was unavailable
    for a while neither creates an event by coming back nor hides a change that happened meanwhile."""

    def __init__(self, hass: HomeAssistant) -> None:
        self._hass = hass
        self._last: dict[str, str] = {}

    @callback
    def async_track(self, logged: Iterable[str], states: Mapping[str, State]) -> None:
        """The set of logged entities may have changed. New ones start without an event."""
        last: dict[str, str] = {}
        for entity_id in logged:
            if (known := self._last.get(entity_id)) is not None:
                last[entity_id] = known
            elif (state := states.get(entity_id)) is not None and state.state not in NO_STATE:
                last[entity_id] = state.state
        self._last = last

    @callback
    def async_check(self, entity_id: str, uid: str, new: State) -> dict[str, Any] | None:
        if new.state in NO_STATE:
            return None
        previous = self._last.get(entity_id)
        self._last[entity_id] = new.state
        # While HA starts, integrations restore and correct their states: that is not news.
        if previous in (None, new.state) or self._hass.state is not CoreState.running:
            return None
        domain = entity_id.partition(".")[0]
        row: dict[str, Any] = {
            "event_id": f"ev_{secrets.token_hex(12)}",
            "entity_id": entity_id,
            "uid": uid,
            "kind": domain,
            "state": new.state,
            "previous": previous,
            "ts": new.last_changed_timestamp,
        }
        severity = event_severity(domain, new.state, new.attributes.get("device_class"))
        if severity != "normal":
            row["severity"] = severity
        return row


class EventSpool:
    """Runs on the worker thread. Keeps every event until the backend has confirmed it."""

    def __init__(self, rows: Iterable[dict[str, Any]] = ()) -> None:
        self._rows: dict[str, dict[str, Any]] = {row["event_id"]: row for row in rows}
        self._sent: set[str] = set()
        self._trim()

    def __len__(self) -> int:
        return len(self._rows)

    def as_dict(self) -> dict[str, Any]:
        return {"events": list(self._rows.values())}

    def _trim(self) -> None:
        dropped = 0
        while len(self._rows) > MAX_EVENTS:
            event_id = next(iter(self._rows))
            del self._rows[event_id]
            self._sent.discard(event_id)
            dropped += 1
        if dropped:
            _LOGGER.debug("Event log full: %s oldest events dropped", dropped)

    def add(self, row: dict[str, Any]) -> None:
        self._rows[row["event_id"]] = row
        self._trim()

    def applied(self, event_ids: Iterable[str]) -> bool:
        """True if something was removed."""
        before = len(self._rows)
        for event_id in event_ids:
            self._rows.pop(event_id, None)
            self._sent.discard(event_id)
        return len(self._rows) != before

    def new_connection(self) -> None:
        """Everything not confirmed goes out again."""
        self._sent.clear()

    def take(self) -> list[dict[str, Any]]:
        """The next events that were not sent on this connection, oldest first."""
        batch = [row for event_id, row in self._rows.items() if event_id not in self._sent]
        batch = batch[:EVENT_BATCH]
        self._sent.update(row["event_id"] for row in batch)
        return batch
