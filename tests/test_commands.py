"""Allowlist, sensitivity, step-up signatures, exactly-once. Switched off in the released plugin."""

from __future__ import annotations

import asyncio

import pytest
from app_sim import Connection, Refused, new_key, signing
from cryptography.hazmat.primitives.asymmetric import ed25519

from .conftest import OWNER, PANEL, RESIDENT, member, members, quiet, rows

pytestmark = pytest.mark.usefixtures("phase2")


async def test_ordinary_control(start) -> None:
    rig = await start()
    conn = await rig.lan()
    assert (await conn.submit("light.kitchen", "turn_on", {"brightness": "200"}))["status"] == "done"
    assert (await conn.submit("lock.front", "lock"))["status"] == "done"
    assert (await conn.submit("cover.garage", "stop"))["status"] == "done"
    assert (await conn.submit("climate.hall", "set_temperature", {"temperature": "21.5"}))["status"] == "done"
    assert [(c.domain, c.service, dict(c.data)) for c in rig.calls] == [
        ("light", "turn_on", {"entity_id": "light.kitchen", "brightness": 200}),
        ("lock", "lock", {"entity_id": "lock.front"}),
        ("cover", "stop_cover", {"entity_id": "cover.garage"}),
        ("climate", "set_temperature", {"entity_id": "climate.hall", "temperature": 21.5}),
    ]


@pytest.mark.parametrize(
    ("entity_id", "action", "params"),
    [
        ("button.homelink", "press", {}),
        ("script.open_garage", "turn_on", {}),
        ("scene.leave", "turn_on", {}),
        ("automation.garage", "trigger", {}),
        ("climate.hall", "set_preset_mode", {"preset_mode": "away"}),
        ("climate.hall", "set_temperature", {"temperature": "20", "hvac_mode": "off"}),
        ("light.kitchen", "toggle", {}),
        ("light.kitchen", "turn_on", {"effect": "x"}),
        ("light.kitchen", "turn_on", {"entity_id": "lock.front"}),
        ("homeassistant.x", "restart", {}),
        ("group.all", "turn_on", {}),
        ("cover.blind", "set_position", {"position": "50"}),
    ],
)
async def test_not_on_the_allowlist(start, entity_id, action, params) -> None:
    table = rows() | {entity_id: {"level": "control_sensitive", "attrs": []}}
    owner = member("owner", "resident", table)
    rig = await start(policy_members=members(mem_owner=owner))
    conn = await rig.lan()
    assert (await conn.submit(entity_id, action, params))["code"] == "not_allowed"
    with pytest.raises(Refused, match="not_allowed"):
        await conn.stepup(entity_id, action, params)
    # The backend cannot widen it either
    result = await rig.backend.execute(OWNER, "dev_owner", entity_id, action, params)
    assert (result["ok"], result["code"]) == (False, "not_allowed")
    assert rig.calls == []


@pytest.mark.parametrize(
    ("entity_id", "params", "code"),
    [
        ("light.kitchen, lock.front", {}, "bad_request"),
        ("light.kitchen", {"brightness": "256"}, "bad_request"),
        ("light.kitchen", {"brightness": 5}, "bad_request"),
        ("light.hidden", {}, "not_visible"),
        ("light.no_unique_id", {}, "not_visible"),
        ("light.missing", {}, "not_visible"),
    ],
)
async def test_malformed_or_invisible(start, entity_id, params, code) -> None:
    rig = await start()
    assert (await (await rig.lan()).submit(entity_id, "turn_on", params))["code"] == code
    assert rig.calls == []


@pytest.mark.parametrize(
    ("entity_id", "action", "params"),
    [
        ("lock.front", "unlock", {}),
        ("lock.front", "open", {}),
        ("cover.garage", "open", {}),
        ("cover.garage", "close", {}),
        ("cover.group", "open", {}),
        ("cover.blind", "open", {}),
        ("switch.pump", "turn_on", {}),
        ("input_boolean.auto_garage", "turn_off", {}),
        ("climate.hall", "set_hvac_mode", {"hvac_mode": "off"}),
        ("climate.hall", "set_temperature", {"temperature": "31"}),
        ("climate.hall", "set_temperature", {"temperature": "9.9"}),
    ],
)
async def test_sensitive_needs_approval_then_works_once(start, entity_id, action, params) -> None:
    rig = await start()
    conn = await rig.lan()
    assert (await conn.submit(entity_id, action, params))["code"] == "approval_required"
    result = await rig.backend.execute(OWNER, "dev_owner", entity_id, action, params)
    assert result["code"] == "approval_required"
    assert rig.calls == []
    assert (await conn.approved(entity_id, action, params))["status"] == "done"
    assert len(rig.calls) == 1


async def test_ordinary_mark_cannot_downgrade_guarded_things(start) -> None:
    rig = await start()
    rig.engine.store.ordinary |= {
        "switch.kettle", "cover.blind", "cover.garage", "cover.group", "lock.front",
        "input_boolean.auto_garage",
    }
    rig.engine.store.pinned |= {"input_boolean.auto_garage"}
    conn = await rig.lan()
    assert (await conn.submit("switch.kettle", "turn_on"))["status"] == "done"
    assert (await conn.submit("cover.blind", "open"))["status"] == "done"
    for entity_id, action in (
        ("cover.garage", "open"), ("cover.group", "open"), ("lock.front", "unlock"),
        ("input_boolean.auto_garage", "turn_on"),
    ):
        assert (await conn.submit(entity_id, action))["code"] == "approval_required"
    assert len(rig.calls) == 2


async def test_overriding_device_class_does_not_hide_a_garage_door(start) -> None:
    from homeassistant.helpers import entity_registry as er

    rig = await start()
    rig.engine.store.ordinary.add("cover.garage")
    er.async_get(rig.hass).async_update_entity("cover.garage", device_class="blind")
    rig.hass.states.async_set("cover.garage", "closed", {"device_class": "blind"})
    await asyncio.sleep(1.3)
    assert (await (await rig.lan()).submit("cover.garage", "open"))["code"] == "approval_required"


TAMPER = {
    "home_id": "home_b", "link_id": "link_other", "member_id": RESIDENT, "device_id": "dev_other",
    "command_id": "cmd_other", "entity_id": "lock.back", "action": "lock",
    "params": {"x": "1"}, "nonce": "AAAA", "expires_at": 1,
}


@pytest.mark.parametrize("field", list(TAMPER))
async def test_signature_covers_every_field(start, field) -> None:
    rig = await start()
    conn = await rig.lan()
    body = await conn.stepup("lock.front", "unlock")
    approval = conn.approve(body, **{field: TAMPER[field]})
    reply = await conn.submit("lock.front", "unlock", command_id=body["command_id"], approval=approval)
    assert reply["code"] == "bad_signature"
    # the nonce is burnt by the failed attempt
    reply = await conn.submit(
        "lock.front", "unlock", command_id=body["command_id"], approval=conn.approve(body)
    )
    assert reply["code"] == "replayed"
    assert rig.calls == []


async def test_wrong_key_and_swapped_command(start) -> None:
    rig = await start()
    conn = await rig.lan()
    real, rig.owner.approval_key = rig.owner.approval_key, new_key()
    assert (await conn.approved("lock.front", "unlock"))["code"] == "bad_signature"
    # signing with the deviceKey is not an approval either
    rig.owner.approval_key = rig.owner.device_key
    assert (await conn.approved("lock.front", "unlock"))["code"] == "bad_signature"
    rig.owner.approval_key = real
    # approval for closing the garage used for opening the lock
    body = await conn.stepup("cover.garage", "close")
    reply = await conn.submit(
        "lock.front", "unlock", command_id=body["command_id"], approval=conn.approve(body)
    )
    assert reply["code"] == "bad_signature"
    assert rig.calls == []


async def test_nonce_is_single_use(start) -> None:
    rig = await start()
    conn = await rig.lan()
    body = await conn.stepup("lock.front", "unlock")
    approval = conn.approve(body)
    assert (await conn.submit("lock.front", "unlock", command_id=body["command_id"],
                              approval=approval))["status"] == "done"
    assert (await conn.submit("lock.front", "unlock", approval=approval))["code"] == "replayed"
    assert len(rig.calls) == 1


async def test_same_command_id_runs_once_across_lan_and_wan(start) -> None:
    rig = await start()
    conn = await rig.lan()
    first = await conn.submit("light.kitchen", "turn_on", command_id="cmd_1")
    again = await conn.submit("light.kitchen", "turn_on", command_id="cmd_1")
    wan = await rig.backend.execute(OWNER, "dev_owner", "light.kitchen", "turn_on", command_id="cmd_1")
    assert first["status"] == again["status"] == "done" and wan["ok"]
    assert (await conn.submit("light.kitchen", "turn_off", command_id="cmd_1"))["code"] == "replayed"
    # another device cannot claim the id
    other = await rig.lan(rig.make_app(RESIDENT, "dev_r"))
    assert (await other.submit("light.kitchen", "turn_on", command_id="cmd_1"))["code"] == "replayed"
    assert len(rig.calls) == 1


async def test_expired_challenge(start, monkeypatch) -> None:
    monkeypatch.setattr("custom_components.home3d.commands.CHALLENGE_TTL", 1)
    rig = await start()
    conn = await rig.lan()
    body = await conn.stepup("lock.front", "unlock")
    await asyncio.sleep(2.1)
    reply = await conn.submit(
        "lock.front", "unlock", command_id=body["command_id"], approval=conn.approve(body)
    )
    assert reply["code"] in ("expired", "replayed")
    assert rig.calls == []


async def test_challenge_lifetime_is_at_most_60_seconds(start) -> None:
    rig = await start()
    body = await (await rig.lan()).stepup("lock.front", "unlock")
    assert 0 < body["expires_at"] - rig.engine.store.clock.now() <= 60
    assert (body["entity_name"], body["area"], body["state"]) == ("Front", "Hall", "locked")
    assert body["home_name"] == "Lake House"


async def test_state_change_between_prompt_and_command(start) -> None:
    rig = await start()
    conn = await rig.lan()
    body = await conn.stepup("cover.garage", "open")
    rig.hass.states.async_set("cover.garage", "open", {"device_class": "garage"})
    reply = await conn.submit(
        "cover.garage", "open", command_id=body["command_id"], approval=conn.approve(body)
    )
    assert reply["code"] == "state_changed"
    assert rig.calls == []


async def test_only_approver_devices(start) -> None:
    rig = await start()
    # The owner's second phone: right member, but never enrolled as an approver
    second = await rig.lan(rig.make_app(OWNER, "dev_owner_2"))
    with pytest.raises(Refused, match="not_approver"):
        await second.stepup("lock.front", "unlock")
    assert (await second.submit("lock.front", "unlock"))["code"] == "not_approver"
    # The approver's nonce does not work from another device
    conn = await rig.lan()
    body = await conn.stepup("lock.front", "unlock")
    rig.engine.store.approvers["dev_owner_2"] = dict(rig.engine.store.approvers["dev_owner"])
    reply = await second.submit(
        "lock.front", "unlock", command_id=body["command_id"], approval=conn.approve(body)
    )
    assert reply["code"] == "replayed"
    assert rig.calls == []


async def test_approver_device_of_another_member(start) -> None:
    """The enrolment is for one person on one device, not for whoever holds the device now."""
    rig = await start()
    conn = await rig.lan(rig.make_app(RESIDENT, "dev_owner"))
    with pytest.raises(Refused, match="not_approver"):
        await conn.stepup("lock.front", "unlock")
    assert (await conn.submit("lock.front", "unlock"))["code"] == "not_approver"


async def test_level_control_is_not_enough_for_sensitive(start) -> None:
    rig = await start()
    panel = rig.make_app(PANEL, "dev_panel")
    conn = await rig.lan(panel, grant=rig.grant(panel, kind="panel"))
    assert (await conn.submit("light.kitchen", "turn_on"))["status"] == "done"
    assert (await conn.submit("lock.front", "unlock"))["code"] == "forbidden"


async def test_sensitive_offline_limits(start) -> None:
    """Within 24 h only owner and admins."""
    rig = await start(offline_for=23 * 3600)
    conn = await rig.lan()
    assert (await conn.approved("lock.front", "unlock"))["status"] == "done"
    adult = rig.make_app(RESIDENT, "dev_r")
    rig.engine.store.approvers["dev_r"] = {
        "member_id": RESIDENT, "approval_pubkey": rig.engine.store.approvers["dev_owner"]["approval_pubkey"],
    }
    assert (await (await rig.lan(adult)).submit("lock.front", "unlock"))["code"] == "forbidden"


async def test_sensitive_stops_after_24_hours_offline(start) -> None:
    rig = await start(offline_for=24 * 3600 + 60)
    conn = await rig.lan()
    assert (await conn.submit("light.kitchen", "turn_on"))["status"] == "done"
    with pytest.raises(Refused, match="offline_limit"):
        await conn.stepup("lock.front", "unlock")


async def test_ha_failure_is_reported(start) -> None:
    from homeassistant.exceptions import HomeAssistantError

    rig = await start()

    def boom(_call) -> None:
        raise HomeAssistantError("jammed")

    rig.hass.services.async_register("light", "turn_on", boom)
    assert (await (await rig.lan()).submit("light.kitchen", "turn_on"))["code"] == "ha_error"


async def test_losing_the_connection_does_not_repeat_or_lose_the_command(start) -> None:
    rig = await start()
    gate = asyncio.Event()
    ran: list[str] = []

    async def slow(_call) -> None:
        await gate.wait()
        ran.append("x")

    rig.hass.services.async_register("light", "turn_on", slow)
    conn = await rig.lan()
    await conn.send({"type": "command.submit", "command_id": "cmd_x", "entity_id": "light.kitchen",
                     "action": "turn_on", "params": {}})
    await asyncio.sleep(0.2)
    await conn.close()
    again = await rig.lan()
    pending = asyncio.create_task(again.submit("light.kitchen", "turn_on", command_id="cmd_x"))
    await asyncio.sleep(0.2)
    gate.set()
    assert (await pending)["status"] == "done"
    assert ran == ["x"]


# --- over the tunnel ----------------------------------------------------------------


async def test_command_and_stepup_through_the_tunnel(start) -> None:
    rig = await start()
    assert (await rig.backend.execute(OWNER, "dev_owner", "light.kitchen", "turn_on"))["ok"]
    request = {"type": "stepup.request", "request_id": "r1", "member_id": OWNER,
               "device_id": "dev_owner", "command_id": "cmd_9", "entity_id": "lock.front",
               "action": "unlock", "params": {}}
    await rig.backend.send(request)
    env = (await rig.backend.wait("stepup.challenge", request_id="r1"))["challenge"]
    body = signing.open_envelope(signing.DOMAIN_STEPUP, {"link": rig.owner.link_pubkey}, env)
    approval = Connection(rig.owner, None).approve(body)
    result = await rig.backend.execute(
        OWNER, "dev_owner", "lock.front", "unlock", command_id="cmd_9", approval=approval
    )
    assert result["ok"]
    assert [c.service for c in rig.calls] == ["turn_on", "unlock"]
    await rig.backend.send(request | {"device_id": "dev_nobody", "request_id": "r2"})
    assert (await rig.backend.wait("error", request_id="r2"))["code"] == "not_approver"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"key": ed25519.Ed25519PrivateKey.generate()},
        {"link_id": "link_other"},
        {"tunnel_epoch": 0},
        {"tunnel_epoch": 99},
        {"ttl": -1},
    ],
    ids=["wrong-key", "wrong-link", "old-epoch", "future-epoch", "expired"],
)
async def test_bad_command_envelopes_are_dropped(start, kwargs) -> None:
    rig = await start()
    env = rig.backend.command(OWNER, "dev_owner", "light.kitchen", "turn_on", **kwargs)
    await rig.backend.send({"type": "command.execute", "command": env})
    await rig.backend.send({"type": "command.execute", "command": env | {"d": "home3d.watch.v1"}})
    # unsigned: what a compromised edge could inject
    await rig.backend.send({"type": "command.execute", "entity_id": "light.kitchen", "action": "turn_on"})
    await quiet(rig.backend, "command.result")
    assert rig.calls == []
    assert (await rig.backend.execute(OWNER, "dev_owner", "light.kitchen", "turn_on"))["ok"]


async def test_replayed_envelope_and_too_long_lifetime(start) -> None:
    rig = await start()
    env = rig.backend.command(OWNER, "dev_owner", "light.kitchen", "turn_on")
    for _ in range(3):
        await rig.backend.send({"type": "command.execute", "command": env})
        assert (await rig.backend.wait("command.result"))["ok"]
    assert len(rig.calls) == 1
    result = await rig.backend.execute(OWNER, "dev_owner", "light.kitchen", "turn_on", ttl=3600)
    assert result["code"] == "bad_request"


async def test_revoked_or_removed_wan_member(start) -> None:
    rig = await start()
    await rig.backend.send(
        {"type": "revocations.push", "revocations": rig.backend.revocations(1, ["dev_r"], [])}
    )
    assert (await rig.backend.execute(RESIDENT, "dev_r", "light.kitchen", "turn_on"))["code"] == "revoked"
    assert (await rig.backend.execute("mem_x", "dev_x", "light.kitchen", "turn_on"))["code"] == "not_member"
    assert rig.calls == []
