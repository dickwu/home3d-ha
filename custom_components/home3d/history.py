"""Answers ``history.query`` from Home Assistant's recorder.

The caller has already checked the member's policy row. Rows are read page by page and thinned while
reading, so a chatty sensor costs time but not memory.
"""

from __future__ import annotations

import math
import time
from datetime import datetime
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util

from .const import HISTORY_STATISTICS_AFTER, HISTORY_TIMEOUT
from .signing import SignatureError

PAGE = 5_000
HOUR = 3600


class Thinner:
    """At most ``limit`` points, ascending. Exact while they fit, then per time slot: the lowest and
    highest value of a number, or the last of any other state."""

    def __init__(self, start: float, end: float, limit: int) -> None:
        self._start = start
        self._limit = limit
        self._slots = max(1, limit // 2)
        self._width = max((end - start) / self._slots, 1e-6)
        self._exact: list[tuple[float, str]] | None = []
        self._low: dict[int, tuple[float, float, str]] = {}  # slot -> (value, ts, state)
        self._high: dict[int, tuple[float, float, str]] = {}
        self._last: dict[int, tuple[float, str]] = {}
        self._at = -math.inf

    def add(self, ts: float, state: str) -> None:
        ts = max(ts, self._start)  # the state that was already in force at the start
        if ts <= self._at:
            return
        self._at = ts
        if self._exact is None:
            self._add_to_slot(ts, state)
            return
        self._exact.append((ts, state))
        if len(self._exact) > self._limit:
            exact, self._exact = self._exact, None
            for row in exact:
                self._add_to_slot(*row)

    def _add_to_slot(self, ts: float, state: str) -> None:
        slot = min(int((ts - self._start) / self._width), self._slots - 1)
        self._last[slot] = (ts, state)
        try:
            value = float(state)
        except ValueError:
            return
        if not math.isfinite(value):
            return
        if slot not in self._low or value < self._low[slot][0]:
            self._low[slot] = (value, ts, state)
        if slot not in self._high or value > self._high[slot][0]:
            self._high[slot] = (value, ts, state)

    def points(self) -> list[list[Any]]:
        rows = self._exact
        if rows is None:
            rows = []
            for slot, last in sorted(self._last.items()):
                if slot in self._low:
                    rows += sorted({self._low[slot][1:], self._high[slot][1:]})
                else:
                    rows.append(last)
        return [[ts, state] for ts, state in rows[-self._limit :]]


async def async_query(
    hass: HomeAssistant, entity_ids: list[str], start: int, end: int, max_points: int
) -> list[dict[str, Any]]:
    """Home Assistant's loop. The database work runs in the recorder's own executor."""
    if "recorder" not in hass.config.components:
        raise SignatureError("unavailable", "the recorder is not running")
    from homeassistant.helpers.recorder import get_instance

    deadline = time.monotonic() + HISTORY_TIMEOUT

    def read() -> list[dict[str, Any]]:
        return [
            {"entity_id": entity_id,
             "points": _read_entity(hass, entity_id, start, end, max_points, deadline)}
            for entity_id in entity_ids
        ]

    return await get_instance(hass).async_add_executor_job(read)


def _read_entity(
    hass: HomeAssistant, entity_id: str, start: int, end: int, max_points: int, deadline: float
) -> list[list[Any]]:
    if start >= end:
        return []
    thinner = Thinner(start, end, max_points)
    cursor = float(start)
    if end - start > HISTORY_STATISTICS_AFTER and entity_id.startswith("sensor."):
        cursor = _read_statistics(hass, entity_id, start, end, thinner)
    _read_states(hass, entity_id, cursor, end, thinner, deadline)
    return thinner.points()


def _read_statistics(
    hass: HomeAssistant, entity_id: str, start: int, end: int, thinner: Thinner
) -> float:
    """Hourly values. Returns where they stop: the plain states continue from there."""
    from homeassistant.components.recorder.statistics import statistics_during_period

    rows = statistics_during_period(
        hass, dt_util.utc_from_timestamp(start), dt_util.utc_from_timestamp(end), {entity_id},
        "hour", None, {"mean", "state"},
    ).get(entity_id, [])
    cursor = float(start)
    for row in rows:
        value = row.get("mean")
        if value is None:
            value = row.get("state")
        if row["start"] < start or row["start"] + HOUR > end:
            continue  # an hour that is only partly inside the allowed range
        if value is not None:
            thinner.add(row["start"], str(round(value, 3)))
        cursor = row["start"] + HOUR
    return cursor


def _read_states(
    hass: HomeAssistant, entity_id: str, start: float, end: int, thinner: Thinner, deadline: float
) -> None:
    from homeassistant.components.recorder.history import state_changes_during_period

    cursor: datetime = dt_util.utc_from_timestamp(start)
    until, first = dt_util.utc_from_timestamp(end), True
    while True:
        if time.monotonic() > deadline:
            raise SignatureError("unavailable", "history took too long")
        rows = state_changes_during_period(
            hass, cursor, until, entity_id, no_attributes=True, limit=PAGE,
            include_start_time_state=first,
        ).get(entity_id, [])
        for row in rows:
            if row.state is not None:
                thinner.add(max(row.last_updated_timestamp, start), row.state)
        if len(rows) < PAGE or rows[-1].last_updated <= cursor:
            return
        cursor, first = rows[-1].last_updated, False
