"""Read live HA trace models and restored fixture data, never a live installation."""

import json
from datetime import UTC, datetime
from unittest.mock import Mock

import pytest
from homeassistant.components.trace.const import DATA_TRACE, DATA_TRACES_RESTORED
from homeassistant.components.trace.models import ActionTrace, TraceBuckets
from homeassistant.core import Context

from custom_components.home3d.automation_traces import async_timeline
from custom_components.home3d.signing import SignatureError


async def test_trace_projection(hass):
    hass.config.components.add("trace")
    hass.data[DATA_TRACES_RESTORED] = True
    trace = ActionTrace("test", {"code": "sensitive"}, None, Context())
    first = datetime(2026, 1, 1, tzinfo=UTC)
    later = "2026-01-02T00:00:00+00:00"
    step = Mock()
    step.as_dict.return_value = {"timestamp": later, "changed_variables": {"state": "sensitive"}}
    failed = Mock()
    failed.as_dict.return_value = {"timestamp": first, "error": "sensitive"}
    trace.set_trace({"action/0": [step, failed], "sensor.sensitive": [step]})
    trace.finished()
    hass.data[DATA_TRACE] = {
        "script.test": TraceBuckets(runs={trace.run_id: trace}, not_triggered={})
    }
    history = await async_timeline(hass, "script", "test", None)
    detail = await async_timeline(hass, "script", "test", trace.run_id)
    assert history == {"runs": [detail["run"]], "truncated": False}
    assert detail["run"]["run_id"] == trace.run_id
    assert detail["run"]["state"] == "stopped"
    assert detail["steps"] == [
        {"path": "action/0", "timestamp": first.isoformat(), "error": True},
        {"path": "action/0", "timestamp": later, "error": False},
        {"path": "[redacted]", "timestamp": later, "error": False},
    ]
    assert "sensitive" not in json.dumps(detail)
    with pytest.raises(SignatureError, match="not_found"):
        await async_timeline(hass, "automation", "test", trace.run_id)


async def test_trace_bounds(hass, monkeypatch):
    hass.config.components.add("trace")
    timestamp = "2026-12-01T02:00:00+00:00"
    row = {"run_id": "a", "state": "running", "timestamp": {"start": timestamp}}
    older = row | {"run_id": "b", "timestamp": {"start": "2025-12-01T02:00:00+00:00"}}

    async def traces(hass, domain, key, run_id):
        if run_id is None:
            return [older] + [row] * 200
        return row | {"trace": {"action/0": [{"timestamp": timestamp}] * 501}}

    monkeypatch.setattr("custom_components.home3d.automation_traces.async_trace", traces)
    history = await async_timeline(hass, "automation", "test", None)
    assert history["truncated"] and len(history["runs"]) == 200
    assert {r["run_id"] for r in history["runs"]} == {"a"}
    detail = await async_timeline(hass, "automation", "test", "a")
    assert detail["truncated"] and len(detail["steps"]) == 500
