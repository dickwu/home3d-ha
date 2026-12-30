"""Project HA traces onto a small timeline. Never serialize raw trace variables."""

import re
from datetime import datetime
from heapq import nlargest, nsmallest
from typing import Any, Literal

from homeassistant.core import HomeAssistant

from .automation_adapters import async_trace
from .signing import SignatureError

_MAX_RUNS = 200
_MAX_STEPS = 500
# Paths can contain integration/user-provided identifiers. Allow structural segments only.
_SEGMENT = re.compile(
    r"(?:[0-9]+|action|condition|trigger|sequence|choose|conditions|default|repeat|until|while|"
    r"parallel|if|then|else|wait_for_trigger|variables|or|and|not)"
)


def _path(value: str | None) -> str | None:
    if value is None:
        return None
    if len(value) > 256 or not all(_SEGMENT.fullmatch(s) for s in value.split("/")):
        return "[redacted]"
    return value


def _time(value: datetime | str) -> str:
    # Live trace objects have datetime values, restored traces have ISO strings.
    return (datetime.fromisoformat(value) if isinstance(value, str) else value).isoformat()


def _run(row: dict[str, Any]) -> dict[str, Any]:
    times = row["timestamp"]
    return {
        "run_id": row["run_id"],
        "state": row["state"],
        "script_execution": row.get("script_execution"),
        "last_step": _path(row.get("last_step")),
        "start": _time(times["start"]),
        "finish": _time(times["finish"]) if times.get("finish") else None,
    }


async def async_timeline(
    hass: HomeAssistant, domain: Literal["automation", "script"], key: str | None, run_id: str | None
) -> dict[str, Any]:
    if not key or "trace" not in hass.config.components:
        if run_id is None:
            return {"runs": [], "truncated": False}
        raise SignatureError("not_found")
    try:
        raw = await async_trace(hass, domain, key, run_id)
    except KeyError as err:
        raise SignatureError("not_found") from err
    if isinstance(raw, list):
        runs = nlargest(_MAX_RUNS, map(_run, raw), key=lambda r: datetime.fromisoformat(r["start"]))
        return {"runs": runs, "truncated": len(raw) > len(runs)}

    steps = (
        {
            "path": _path(path),
            "timestamp": _time(step["timestamp"]),
            "error": "error" in step or bool(step.get("template_errors")),
        }
        for path, entries in raw["trace"].items()
        for step in entries
    )
    ordered = nsmallest(_MAX_STEPS + 1, steps, key=lambda s: datetime.fromisoformat(s["timestamp"]))
    return {"run": _run(raw), "steps": ordered[:_MAX_STEPS], "truncated": len(ordered) > _MAX_STEPS}
