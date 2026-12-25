"""Defects found in earlier reviews, one section each. Some need the parts that are switched off."""

from __future__ import annotations

import asyncio

import pytest
from homeassistant.helpers import entity_registry as er

from custom_components.home3d.audit import CAPACITY
from custom_components.home3d.const import (
    MAX_DEDUPE_PER_DEVICE,
    MAX_MIRRORED_ENTITIES,
    STATE_BATCH_BYTES,
)
from custom_components.home3d.policy import Session
from custom_components.home3d.signing import SignatureError

from .conftest import DAY, OWNER, member, members, quiet, reload


def advance(rig, seconds: int) -> None:
    """Move the plugin's clock forward."""
    rig.engine.store.clock._base_mono -= seconds


# --- 1. watch renewal ---------------------------------------------------------------


async def test_watch_renewal(start) -> None:
    """The backend renews every 30 s with 90 s to live. State stops only when it no longer does."""
    rig = await start()
    await asyncio.sleep(0.3)  # the first flush after setup marks everything as changed

    async def watch(*entities: str, **over) -> None:
        await rig.backend.send({"type": "watch.set", "watch": rig.backend.watch(list(entities), **over)})

    async def received() -> dict[str, str]:
        batch = await rig.backend.wait("state.batch", timeout=3)
        return {s["entity_id"]: s["state"] for s in batch["states"]}

    await watch("light.kitchen", "sensor.power", ttl=90)
    assert await received() == {"light.kitchen": "off", "sensor.power": "12"}
    advance(rig, 60)
    await watch("light.kitchen", "sensor.power", ttl=60 + 90, resend=False)
    await quiet(rig.backend, "state.batch")  # a renewal repeats nothing
    advance(rig, 60)  # the first watch is over by now
    rig.hass.states.async_set("light.kitchen", "on")
    assert await received() == {"light.kitchen": "on"}
    await watch("light.kitchen", "sensor.power", "lock.front", ttl=120 + 30, resend=False)
    assert await received() == {"lock.front": "locked"}  # only what is new
    await watch("light.kitchen", "sensor.power", ttl=120 + 30, resend=True)
    assert await received() == {"light.kitchen": "on", "sensor.power": "12"}
    advance(rig, 60)  # not renewed
    rig.hass.states.async_set("light.kitchen", "off")
    await quiet(rig.backend, "state.batch")
    await watch("light.kitchen", ttl=180 + 90, resend=False)  # what was missed meanwhile arrives
    assert await received() == {"light.kitchen": "off"}


# --- 2. frame size ------------------------------------------------------------------


async def test_large_home_is_split_into_frames(hass, start, caplog) -> None:
    table = {
        f"sensor.big_{n}": {"level": "view", "attrs": ["text"]} for n in range(MAX_MIRRORED_ENTITIES)
    }
    rig = await start(policy_members=members(mem_owner=member("owner", "resident", table)))
    await rig.backend.wait("registry.sync")
    registry = er.async_get(hass)
    for number in range(MAX_MIRRORED_ENTITIES + 200):
        entity_id = registry.async_get_or_create(
            "sensor", "test", f"big_{number}", suggested_object_id=f"big_{number}"
        ).entity_id
        hass.states.async_set(entity_id, "1", {"text": "湖" * 400})
    hass.states.async_set("sensor.big_1", "1", {"text": "x" * (STATE_BATCH_BYTES + 1)})
    hass.states.async_set("sensor.big_2", "1", {"text": object()})
    table: list[str] = []
    while len(table) < MAX_MIRRORED_ENTITIES:
        table = [e["entity_id"] for e in (await rig.backend.wait("registry.sync", timeout=20))["entities"]]
    assert len(table) == MAX_MIRRORED_ENTITIES
    left_out = [r.getMessage() for r in caplog.records if "Left out" in r.getMessage()]
    assert len(left_out) == 1 and str(MAX_MIRRORED_ENTITIES) in left_out[0]

    await asyncio.sleep(1)  # let the last registry refresh pass
    rig.backend.largest_frame = 0
    watched = [e for e in table if e.startswith("sensor.big_")]
    await rig.backend.send({"type": "watch.set", "watch": rig.backend.watch(watched)})
    got: list[dict] = []
    frames = 0
    while len(got) < len(watched):
        got += (await rig.backend.wait("state.batch"))["states"]
        frames += 1
    by_id = {s["entity_id"]: s for s in got}
    assert by_id.keys() == set(watched) and len(got) == len(watched)
    # What can't be sent whole still arrives, so that the app is not left with an incomplete home.
    assert by_id["sensor.big_1"]["attributes"] == by_id["sensor.big_2"]["attributes"] == {}
    assert by_id["sensor.big_3"]["attributes"] == {"text": "湖" * 400}
    assert frames > 10 and rig.backend.largest_frame <= STATE_BATCH_BYTES
    assert "sensor.big_1" in caplog.text and "sensor.big_2" in caplog.text
    # The tunnel is still in good health, and a row that fits again is sent
    hass.states.async_set("sensor.big_1", "2")
    while (await rig.backend.wait("state.batch"))["states"][0] | {"ts": 0} != {
        "entity_id": "sensor.big_1", "state": "2", "attributes": {}, "ts": 0,
    }:
        pass


@pytest.mark.usefixtures("phase2")
async def test_unserializable_attribute_does_not_break_the_lan(start) -> None:
    rig = await start()
    conn = await rig.lan()
    rig.hass.states.async_set("climate.hall", "heat", {"temperature": object()})
    await asyncio.sleep(0.2)
    states = {s["entity_id"]: s for s in (await conn.subscribe())["states"]}
    assert "light.kitchen" in states and states["climate.hall"]["attributes"] == {}


# --- 3. audit spool -----------------------------------------------------------------


@pytest.mark.usefixtures("phase2")
async def test_full_audit_spool_answers_every_retry(start) -> None:
    rig = await start()
    conn = await rig.lan()
    body = await conn.stepup("lock.front", "unlock")
    audit = rig.engine.audit
    audit.rows.extend({"b": "", "s": ""} for _ in range(CAPACITY - len(audit.rows)))

    async def unlock() -> dict:
        async with asyncio.timeout(3):
            return await conn.submit(
                "lock.front", "unlock", command_id=body["command_id"], approval=conn.approve(body)
            )

    assert (await unlock())["code"] == "rate_limited"
    assert (await unlock())["code"] == "rate_limited"
    assert rig.calls == []
    assert (await conn.submit("light.kitchen", "turn_on"))["status"] == "done"  # ordinary: only counted
    audit.rows.clear()
    assert (await unlock())["status"] == "done"  # neither the id nor the approval was used up
    assert [c.service for c in rig.calls] == ["turn_on", "unlock"]


# --- 4. offline limits need signed contact ------------------------------------------


@pytest.mark.usefixtures("phase2")
@pytest.mark.parametrize(
    "mode",
    ["unsigned", "replayed", "forged", "other-nonce", "old-epoch", "other-link", "other-domain"],
)
async def test_only_a_fresh_signed_ack_counts_as_contact(start, monkeypatch, mode) -> None:
    """A gateway without the signing key must not be able to stretch the offline limits."""
    monkeypatch.setattr("custom_components.home3d.tunnel.HEARTBEAT_INTERVAL", 0.1)
    rig = await start(offline_for=30 * 3600)
    before = rig.engine.store.last_contact
    rig.backend.ack_mode, rig.backend.refuse = mode, False
    for _ in range(4):
        await rig.backend.wait("health")
    await asyncio.sleep(0.05)
    assert rig.engine.store.connected
    assert rig.engine.store.last_contact == before
    assert await rig.lan_code("lock.front", "unlock") == "offline_limit"
    assert await rig.lan_code("light.kitchen", "turn_on") == ""
    advance(rig, 6 * DAY)  # now more than 7 days without the backend, tunnel or not
    assert await rig.lan_code("light.kitchen", "turn_on") == "offline_limit"

    rig.backend.ack_mode = "good"
    rig.backend.inbox.clear()
    for _ in range(3):
        await rig.backend.wait("health")
    assert rig.engine.store.last_contact >= rig.engine.store.clock.now() - 2
    assert await rig.lan_code("light.kitchen", "turn_on") == ""
    assert await rig.lan_code("lock.front", "unlock") == "approval_required"


async def test_contact_is_recorded_right_after_login_and_once_per_nonce(start) -> None:
    rig = await start(offline_for=30 * 3600)
    rig.backend.refuse = False
    await rig.backend.wait("health", timeout=3)  # long before the 30 s heartbeat
    await asyncio.sleep(0.1)
    contact = rig.engine.store.last_contact
    assert contact >= rig.engine.store.clock.now() - 2
    advance(rig, 3600)
    await rig.backend.send({"type": "health.ack", "t": 1, "ack": rig.backend.last_ack})
    await asyncio.sleep(0.1)
    assert rig.engine.store.last_contact == contact


# --- 5. slow service calls ----------------------------------------------------------


@pytest.mark.usefixtures("phase2")
async def test_slow_service_is_unknown_not_failed(start, monkeypatch) -> None:
    monkeypatch.setattr("custom_components.home3d.commands.SERVICE_TIMEOUT", 0.2)
    rig = await start()
    gate = asyncio.Event()
    ran: list[str] = []

    async def slow(_call) -> None:
        ran.append("started")
        await gate.wait()

    rig.hass.services.async_register("light", "turn_on", slow)
    conn = await rig.lan()
    replies = [await conn.submit("light.kitchen", "turn_on", command_id="cmd_slow") for _ in range(2)]
    wan = await rig.backend.execute(OWNER, "dev_owner", "light.kitchen", "turn_on", command_id="cmd_slow")
    gate.set()  # before any assertion: a waiting service would block the teardown
    assert [(r["status"], r.get("code")) for r in replies] == [("rejected", "unknown_result")] * 2
    assert wan["code"] == "unknown_result"
    assert ran == ["started"]


# --- limit behind the refused commands in the responsiveness run ----------------------


@pytest.mark.usefixtures("phase2")
async def test_command_id_memory_is_bounded_per_device(start) -> None:
    """More than 512 commands from one device in 10 minutes are refused; no id is forgotten early."""
    rig = await start()
    session = Session(OWNER, "dev_owner", "wan")

    async def send_all() -> list[str]:
        codes = []
        for number in range(MAX_DEDUPE_PER_DEVICE + 8):
            msg = {"command_id": f"cmd_{number}", "entity_id": "light.kitchen", "action": "turn_on",
                   "params": {}}
            try:
                codes.append(await rig.engine.submit(session, msg) or "done")
            except SignatureError as err:
                codes.append(err.code)
        return codes

    codes = await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(send_all(), rig.engine._loop))
    assert codes == ["done"] * MAX_DEDUPE_PER_DEVICE + ["rate_limited"] * 8
    conn = await rig.lan()
    assert (await conn.submit("light.kitchen", "turn_on", command_id="cmd_0"))["status"] == "done"
    assert len(rig.calls) == MAX_DEDUPE_PER_DEVICE


# --- remote access switch against an older pending save -------------------------------


async def test_older_save_can_not_turn_remote_access_back_on(hass, start, monkeypatch) -> None:
    """A save that started before the switch was flipped must not have the last word."""
    from custom_components.home3d.storage import SnapshotFile

    rig = await start()
    main = rig.engine._main_file
    gate, writing = asyncio.Event(), asyncio.Event()
    build = main._build

    async def slow_build():
        data = await build()  # still says that remote access is on
        writing.set()
        await gate.wait()
        return data

    monkeypatch.setattr(main, "_build", slow_build)
    rig.engine.persist()
    await writing.wait()
    main._build = build
    switched = asyncio.create_task(rig.engine.async_set_remote_access(False))
    rig.engine.persist(delay=0.05)  # and a later one is already planned
    await asyncio.sleep(0.02)
    assert not switched.done()
    gate.set()
    await switched
    fresh = SnapshotFile(hass, main._key, build)
    assert (await fresh.async_load())["remote_access"] is False
    await asyncio.sleep(0.2)
    assert (await fresh.async_load())["remote_access"] is False
    await reload(rig)
    assert rig.engine.remote_access is False


async def test_many_saves_at_once_keep_the_last_choice(hass, start) -> None:
    rig = await start()
    choices = [bool(n % 2) for n in range(9)]  # ends with False
    for choice in choices:
        rig.engine.persist()
        hass.async_create_task(rig.engine.async_set_remote_access(choice))
        rig.engine.persist(delay=0.01)
    await asyncio.sleep(0.3)
    assert (await rig.engine._main_file.async_load())["remote_access"] is False


async def test_unreadable_settings_leave_remote_access_off(hass, start) -> None:
    from pathlib import Path

    rig = await start()
    path = Path(rig.engine._main_file.path)
    assert await hass.config_entries.async_unload(rig.entry.entry_id)
    path.write_text("{broken")
    assert await hass.config_entries.async_setup(rig.entry.entry_id)
    assert rig.entry.runtime_data.engine.remote_access is False
