"""event.batch: what is logged, and that nothing is lost or reported twice."""

from __future__ import annotations

import asyncio

import pytest
from homeassistant.core import CoreState
from homeassistant.helpers import entity_registry as er

from custom_components.home3d.const import MAX_EVENTS
from custom_components.home3d.events import EventSpool, is_logged

from .conftest import quiet, reload


async def next_events(rig) -> list[tuple[str, str | None, str]]:
    batch = await rig.backend.wait("event.batch", timeout=2)
    return [(e["entity_id"], e["previous"], e["state"]) for e in batch["events"]]


@pytest.mark.parametrize(
    ("domain", "device_class", "logged"),
    [("lock", None, True), ("cover", "garage", True), ("cover", "gate", True), ("cover", "door", True),
     ("cover", "blind", False), ("cover", None, False), ("light", None, False), ("sensor", "door", False)]
    + [("binary_sensor", c, True) for c in ("door", "garage_door", "opening", "lock", "motion",
                                            "occupancy", "smoke", "gas", "moisture", "problem")]
    + [("binary_sensor", c, False) for c in ("window", "battery", "connectivity", "presence", None)],
)
def test_which_entities(domain, device_class, logged) -> None:
    assert is_logged(domain, device_class) is logged


async def test_logged_without_a_watch(hass, start) -> None:
    rig = await start()
    hass.states.async_set("lock.front", "unlocked")
    event = (await rig.backend.wait("event.batch", timeout=2))["events"][0]
    assert event | {"event_id": "", "ts": 0} == {
        "event_id": "", "entity_id": "lock.front", "uid": er.async_get(hass).async_get("lock.front").id,
        "kind": "lock", "state": "unlocked", "previous": "locked", "ts": 0,
    }
    assert event["ts"] == hass.states.get("lock.front").last_changed_timestamp
    hass.states.async_set("lock.front", "unlocked", {"changed_by": "x"})  # attributes only
    hass.states.async_set("light.kitchen", "on")
    hass.states.async_set("cover.blind", "open", {"device_class": "blind"})
    await quiet(rig.backend, "event.batch")
    hass.states.async_set("cover.garage", "open", {"device_class": "garage"})
    assert await next_events(rig) == [("cover.garage", "closed", "open")]


async def test_unavailable_is_not_an_event(hass, start) -> None:
    rig = await start()
    for state in ("unavailable", "unknown", "locked"):
        hass.states.async_set("lock.front", state)
    await quiet(rig.backend, "event.batch")
    # but what changed behind an outage is
    hass.states.async_set("lock.front", "unavailable")
    hass.states.async_set("lock.front", "unlocked")
    assert await next_events(rig) == [("lock.front", "locked", "unlocked")]


async def test_startup_restore_is_not_an_event(hass, start) -> None:
    rig = await start()
    hass.set_state(CoreState.starting)
    hass.states.async_set("lock.front", "unlocked")
    await quiet(rig.backend, "event.batch")
    hass.set_state(CoreState.running)
    hass.states.async_set("lock.front", "locked")
    assert await next_events(rig) == [("lock.front", "unlocked", "locked")]


async def test_new_entity_starts_without_an_event(hass, start) -> None:
    rig = await start()
    er.async_get(hass).async_get_or_create(
        "binary_sensor", "test", "smoke", suggested_object_id="smoke", original_device_class="smoke"
    )
    await asyncio.sleep(0.8)
    hass.states.async_set("binary_sensor.smoke", "off", {"device_class": "smoke"})
    await quiet(rig.backend, "event.batch")
    hass.states.async_set("binary_sensor.smoke", "on", {"device_class": "smoke"})
    assert await next_events(rig) == [("binary_sensor.smoke", "off", "on")]


async def test_kept_until_confirmed_also_across_a_restart(hass, start) -> None:
    rig = await start()
    rig.backend.ack_events = False
    hass.states.async_set("lock.front", "unlocked")
    first = (await rig.backend.wait("event.batch"))["events"]
    await quiet(rig.backend, "event.batch")  # once per connection
    await rig.backend.ws.close()
    assert (await rig.backend.wait("event.batch"))["events"] == first
    await asyncio.sleep(1.2)  # written about a second after the event, not only at shutdown
    assert (await rig.engine._events_file.async_load())["events"] == first
    await reload(rig)
    assert (await rig.backend.wait("event.batch"))["events"] == first

    await rig.backend.send({"type": "event.applied", "event_ids": ["ev_unknown", first[0]["event_id"]]})
    await asyncio.sleep(0.05)
    assert len(rig.engine.events) == 0
    await reload(rig)
    await quiet(rig.backend, "event.batch")


async def test_events_during_an_outage_arrive_later(hass, start) -> None:
    rig = await start()
    rig.backend.refuse = True
    await rig.backend.ws.close()
    await asyncio.sleep(0.1)
    for number in range(MAX_EVENTS + 20):
        hass.states.async_set("lock.front", "locked" if number % 2 else "unlocked")
    await asyncio.sleep(0.2)
    assert len(rig.engine.events) == MAX_EVENTS
    rig.backend.refuse = False
    got: list[dict] = []
    while len(got) < MAX_EVENTS:
        got += (await rig.backend.wait("event.batch"))["events"]
    assert len({e["event_id"] for e in got}) == len(got) == MAX_EVENTS
    assert [e["ts"] for e in got] == sorted(e["ts"] for e in got)
    assert got[-1]["ts"] == hass.states.get("lock.front").last_changed_timestamp


async def test_events_from_before_the_switch_wait_for_it(hass, start) -> None:
    rig = await start()
    rig.backend.ack_events = False
    hass.states.async_set("lock.front", "unlocked")
    before = await next_events(rig)
    await rig.engine.async_set_remote_access(False)
    hass.states.async_set("lock.front", "locked")
    await rig.backend.ws.close()
    await quiet(rig.backend, "event.batch", 0.6)
    await rig.engine.async_set_remote_access(True)
    assert await next_events(rig) == before  # nothing that happened while it was off


def test_spool_drops_the_oldest() -> None:
    spool = EventSpool({"event_id": f"ev_{n}"} for n in range(MAX_EVENTS + 5))
    assert len(spool) == MAX_EVENTS
    assert spool.take()[0] == {"event_id": "ev_5"}
