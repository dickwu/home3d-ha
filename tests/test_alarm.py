"""Alarm control panel: registry, states, events, sensitivity, step-up approval, and code redaction."""

from __future__ import annotations

import logging

import pytest
from app_sim import Refused
from homeassistant.core import ServiceCall
from homeassistant.helpers import entity_registry as er

from custom_components.home3d.events import event_severity, is_logged

from .conftest import RESIDENT, member, members, rows

pytestmark = pytest.mark.usefixtures("phase2")

ALARM_ID = "alarm_control_panel.alarmo"
ALARM_ATTRS = [
    "friendly_name", "supported_features", "code_arm_required", "code_format",
    "changed_by", "open_sensors", "delay", "next_state", "code_source", "code",
]


def _setup_alarm(hass, calls: list[ServiceCall], state: str = "disarmed") -> str:
    entry = er.async_get(hass).async_get_or_create(
        "alarm_control_panel", "alarmo", "alarmo_uid", suggested_object_id="alarmo"
    )
    hass.states.async_set(
        ALARM_ID,
        state,
        {
            "friendly_name": "Home Alarm",
            "supported_features": 11,
            "code_arm_required": False,
            "code_format": "number",
            "code": "SHOULD_NEVER_LEAK",
            "delay": 30,
        },
    )
    for svc in ("alarm_arm_away", "alarm_arm_home", "alarm_arm_night", "alarm_disarm", "alarm_trigger"):
        hass.services.async_register("alarm_control_panel", svc, calls.append)
    return entry.id


def _alarm_policy(owner_level: str = "control_sensitive", res_level: str = "control"):
    owner_tbl = rows() | {ALARM_ID: {"level": owner_level, "attrs": ALARM_ATTRS}}
    res_tbl = rows("control") | {ALARM_ID: {"level": res_level, "attrs": ALARM_ATTRS}}
    panel_tbl = rows("control") | {ALARM_ID: {"level": "control", "attrs": ALARM_ATTRS}}
    return members(
        mem_owner=member("owner", "resident", owner_tbl),
        mem_res=member("adult", "resident", res_tbl),
        mem_panel=member("panel", "panel", panel_tbl),
    )


def test_alarm_logged_and_severity() -> None:
    assert is_logged("alarm_control_panel", None) is True
    assert event_severity("alarm_control_panel", "triggered") == "critical"
    assert event_severity("alarm_control_panel", "pending") == "high"
    assert event_severity("alarm_control_panel", "armed_away") == "normal"
    assert event_severity("alarm_control_panel", "disarmed") == "normal"
    assert event_severity("binary_sensor", "on", "smoke") == "critical"
    assert event_severity("binary_sensor", "off", "smoke") == "normal"


async def test_alarm_registry_and_code_attribute_stripped(hass, start) -> None:
    calls: list[ServiceCall] = []
    _setup_alarm(hass, calls)
    rig = await start(policy_members=_alarm_policy())
    reg = await rig.backend.wait("registry.sync", timeout=2)
    assert any(e["entity_id"] == ALARM_ID for e in reg["entities"])
    conn = await rig.lan()
    snap = await conn.subscribe([ALARM_ID])
    row = next(s for s in snap["states"] if s["entity_id"] == ALARM_ID)
    assert row["state"] == "disarmed"
    assert row["attributes"]["supported_features"] == 11
    assert row["attributes"]["code_format"] == "number"
    assert row["attributes"]["code_arm_required"] is False
    assert row["attributes"]["code_source"] == "user"
    assert "code" not in row["attributes"]


async def test_alarm_events_and_severity(hass, start) -> None:
    calls: list[ServiceCall] = []
    _setup_alarm(hass, calls, state="armed_away")
    rig = await start(policy_members=_alarm_policy())
    hass.states.async_set(ALARM_ID, "pending")
    ev1 = (await rig.backend.wait("event.batch", timeout=2))["events"][-1]
    assert (ev1["entity_id"], ev1["previous"], ev1["state"], ev1.get("severity")) == (
        ALARM_ID,
        "armed_away",
        "pending",
        "high",
    )
    hass.states.async_set(ALARM_ID, "triggered")
    ev2 = (await rig.backend.wait("event.batch", timeout=2))["events"][-1]
    assert (ev2["entity_id"], ev2["previous"], ev2["state"], ev2.get("severity")) == (
        ALARM_ID,
        "pending",
        "triggered",
        "critical",
    )
    hass.states.async_set(ALARM_ID, "disarmed")
    ev3 = (await rig.backend.wait("event.batch", timeout=2))["events"][-1]
    assert (ev3["entity_id"], ev3["previous"], ev3["state"]) == (ALARM_ID, "triggered", "disarmed")
    assert "severity" not in ev3


async def test_alarm_arm_from_disarmed_is_ordinary_and_trigger_disallowed(hass, start) -> None:
    calls: list[ServiceCall] = []
    _setup_alarm(hass, calls, state="disarmed")
    rig = await start(policy_members=_alarm_policy())
    res_conn = await rig.lan(rig.make_app(RESIDENT, "dev_res"))
    assert (await res_conn.submit(ALARM_ID, "arm_away"))["status"] == "done"
    assert (await res_conn.submit(ALARM_ID, "arm_home"))["status"] == "done"
    assert (await res_conn.submit(ALARM_ID, "arm_night"))["status"] == "done"
    assert (await res_conn.submit(ALARM_ID, "trigger"))["code"] == "not_allowed"
    assert [(c.domain, c.service, dict(c.data)) for c in calls] == [
        ("alarm_control_panel", "alarm_arm_away", {"entity_id": ALARM_ID}),
        ("alarm_control_panel", "alarm_arm_home", {"entity_id": ALARM_ID}),
        ("alarm_control_panel", "alarm_arm_night", {"entity_id": ALARM_ID}),
    ]


async def test_alarm_disarm_and_mode_change_require_approval_and_redact_code(hass, start, caplog) -> None:
    calls: list[ServiceCall] = []
    _setup_alarm(hass, calls, state="armed_away")
    rig = await start(policy_members=_alarm_policy())
    secret_pin = "984210"

    # Resident with only `control` cannot disarm or change arm mode
    res_conn = await rig.lan(rig.make_app(RESIDENT, "dev_res"))
    assert (await res_conn.submit(ALARM_ID, "disarm", {"code": secret_pin}))["code"] == "forbidden"
    assert (await res_conn.submit(ALARM_ID, "arm_home"))["code"] == "forbidden"

    # Owner without approval gets approval_required
    owner_conn = await rig.lan()
    assert (await owner_conn.submit(ALARM_ID, "disarm", {"code": secret_pin}))["code"] == "approval_required"
    assert (await owner_conn.submit(ALARM_ID, "arm_home"))["code"] == "approval_required"

    # stepup.request must reject code in params
    with pytest.raises(Refused, match="bad_request"):
        await owner_conn.stepup(ALARM_ID, "disarm", {"code": secret_pin})

    # Approved disarm passes code transiently to HA, never logs or audits it
    with caplog.at_level(logging.DEBUG):
        ch = await owner_conn.stepup(ALARM_ID, "disarm")
        res = await owner_conn.submit(
            ALARM_ID,
            "disarm",
            {"code": secret_pin},
            command_id=ch["command_id"],
            approval=owner_conn.approve(ch),
        )
    assert res["status"] == "done"
    assert [(c.domain, c.service, dict(c.data)) for c in calls] == [
        ("alarm_control_panel", "alarm_disarm", {"entity_id": ALARM_ID, "code": secret_pin}),
    ]
    assert secret_pin not in caplog.text
    audit_dump = str(rig.engine.audit.as_dict())
    assert secret_pin not in audit_dump
    for ex in rig.engine.commands._executed.values():
        assert secret_pin not in str(ex.fingerprint)

    # Mode change from armed_away -> armed_home works with approval
    ch2 = await owner_conn.stepup(ALARM_ID, "arm_home")
    res2 = await owner_conn.submit(
        ALARM_ID, "arm_home", {}, command_id=ch2["command_id"], approval=owner_conn.approve(ch2)
    )
    assert res2["status"] == "done"
    assert calls[-1].service == "alarm_arm_home"

    # Invalid code rejected without leaking
    assert (await owner_conn.submit(ALARM_ID, "disarm", {"code": ""}))["code"] == "bad_request"
    assert (await owner_conn.submit(ALARM_ID, "disarm", {"code": "12\n34"}))["code"] == "bad_request"
    assert (await owner_conn.submit(ALARM_ID, "disarm", {"code": "1" * 33}))["code"] == "bad_request"


async def test_alarm_option_b_plugin_stored_pin_and_audit(hass, start, caplog) -> None:
    import base64
    import json
    calls: list[ServiceCall] = []
    _setup_alarm(hass, calls, state="armed_away")
    stored_pin = "731904"
    rig = await start(policy_members=_alarm_policy(), options={"alarm_codes": {ALARM_ID: stored_pin}})

    # State mirror exposes only code_source="plugin", never the stored PIN
    owner_conn = await rig.lan()
    snap = await owner_conn.subscribe([ALARM_ID])
    row = next(s for s in snap["states"] if s["entity_id"] == ALARM_ID)
    assert row["attributes"]["code_source"] == "plugin"
    assert "code" not in row["attributes"]
    assert stored_pin not in str(snap)

    # Disarm still requires Face ID + plugin-verified approval even with plugin-stored PIN
    assert (await owner_conn.submit(ALARM_ID, "disarm"))["code"] == "approval_required"

    # Approved disarm with NO code in command injects stored PIN only at HA service call time
    with caplog.at_level(logging.DEBUG):
        ch = await owner_conn.stepup(ALARM_ID, "disarm")
        res = await owner_conn.submit(
            ALARM_ID, "disarm", {}, command_id=ch["command_id"], approval=owner_conn.approve(ch)
        )
    assert res["status"] == "done"
    assert [(c.domain, c.service, dict(c.data)) for c in calls] == [
        ("alarm_control_panel", "alarm_disarm", {"entity_id": ALARM_ID, "code": stored_pin}),
    ]
    assert stored_pin not in caplog.text
    assert stored_pin not in str(rig.engine.audit.as_dict())
    for ex in rig.engine.commands._executed.values():
        assert stored_pin not in str(ex.fingerprint)

    # Options flow: enabling/disabling stored PIN is audited without leaking PIN
    flow = await hass.config_entries.options.async_init(rig.entry.entry_id)
    new_pin = "552819"
    with caplog.at_level(logging.DEBUG):
        out = await hass.config_entries.options.async_configure(
            flow["flow_id"],
            {
                "share_presence": False,
                "alarm_panel": ALARM_ID,
                "alarm_code": new_pin,
                "clear_alarm_code": False,
            },
        )
    assert out["type"] == "create_entry"
    await hass.async_block_till_done()
    assert rig.entry.options["alarm_codes"] == {ALARM_ID: new_pin}
    assert new_pin not in caplog.text
    audit_bodies = [
        json.loads(base64.urlsafe_b64decode(r["b"] + "==")) for r in rig.entry.runtime_data.engine.audit.rows
    ]
    assert any(
        b["kind"] == "alarm.code_source_changed"
        and b["entity_id"] == ALARM_ID
        and b["code_source"] == "plugin"
        for b in audit_bodies
    )
    assert new_pin not in str(audit_bodies)

    # Clearing stored PIN removes it and records audit entry back to "user"
    flow2 = await hass.config_entries.options.async_init(rig.entry.entry_id)
    out2 = await hass.config_entries.options.async_configure(
        flow2["flow_id"],
        {"share_presence": False, "alarm_panel": ALARM_ID, "clear_alarm_code": True},
    )
    assert out2["type"] == "create_entry"
    await hass.async_block_till_done()
    assert "alarm_codes" not in rig.entry.options
    audit_bodies2 = [
        json.loads(base64.urlsafe_b64decode(r["b"] + "==")) for r in rig.entry.runtime_data.engine.audit.rows
    ]
    assert any(
        b["kind"] == "alarm.code_source_changed" and b["entity_id"] == ALARM_ID and b["code_source"] == "user"
        for b in audit_bodies2
    )
