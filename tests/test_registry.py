"""registry.sync: floors, areas, effective areas, groups, limits and acknowledgement."""

from __future__ import annotations

import asyncio
import time

import pytest
from homeassistant.helpers import (
    area_registry as ar,
    device_registry as dr,
    entity_registry as er,
    floor_registry as fr,
    label_registry as lr,
)
from homeassistant.helpers.json import json_dumps
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.home3d.const import MAX_AREAS, MAX_FLOORS

from .conftest import quiet, reload


@pytest.fixture
async def rig(start):
    rig = await start()
    rig.last = await rig.backend.wait("registry.sync")
    return rig


async def changed(rig, within: float = 1.0) -> dict:
    """The next registry.sync. The contract allows 1 s."""
    began, before = time.monotonic(), rig.last["revision"]
    rig.last = await rig.backend.wait("registry.sync", timeout=within)
    assert rig.last["revision"] == before + 1, "one step per change"
    assert time.monotonic() - began <= within
    return rig.last


def entity(sync: dict, entity_id: str) -> dict:
    return next(e for e in sync["entities"] if e["entity_id"] == entity_id)


async def test_first_sync(hass, rig) -> None:
    hall = ar.async_get(hass).async_get_area_by_name("Hall").id
    assert rig.last["areas"] == [{"ha_area_id": hall, "name": "Hall", "ha_floor_id": None}]
    assert rig.last["floors"] == []
    assert entity(rig.last, "cover.garage") == {
        "uid": er.async_get(hass).async_get("cover.garage").id, "entity_id": "cover.garage",
        "name": "Garage", "device_class": "garage", "ha_area_id": hall, "ha_device_id": None,
        "entity_labels": [],
    }
    ids = {e["entity_id"] for e in rig.last["entities"]}
    assert ids == {
        "light.kitchen", "light.hidden", "switch.pump", "switch.kettle", "input_boolean.auto_garage",
        "climate.hall", "cover.garage", "cover.blind", "cover.group", "lock.front", "sensor.power",
    }  # no button, person, entity without unique_id, and not our own switch


async def test_floor_lifecycle(hass, rig) -> None:
    floors, areas = fr.async_get(hass), ar.async_get(hass)
    hall = areas.async_get_area_by_name("Hall").id
    ground = floors.async_create("1F", level=0)
    assert (await changed(rig))["floors"] == [
        {"ha_floor_id": ground.floor_id, "name": "1F", "level": 0}
    ]
    attic = floors.async_create("Attic")  # no level
    assert (await changed(rig))["floors"][1] == {
        "ha_floor_id": attic.floor_id, "name": "Attic", "level": None,
    }
    areas.async_update(hall, floor_id=ground.floor_id)
    assert (await changed(rig))["areas"][0]["ha_floor_id"] == ground.floor_id
    areas.async_update(hall, floor_id=attic.floor_id)
    assert (await changed(rig))["areas"][0]["ha_floor_id"] == attic.floor_id
    floors.async_update(attic.floor_id, name="Loft", level=2)
    assert (await changed(rig))["floors"][1] == {
        "ha_floor_id": attic.floor_id, "name": "Loft", "level": 2,
    }
    floors.async_update(attic.floor_id, level=None)
    assert (await changed(rig))["floors"][1]["level"] is None
    floors.async_delete(attic.floor_id)
    after = await changed(rig)
    assert [f["name"] for f in after["floors"]] == ["1F"]
    assert after["areas"][0]["ha_floor_id"] is None
    await quiet(rig.backend, "registry.sync", 0.8)


async def test_effective_area(hass, rig) -> None:
    """Entity, else device, else the parent of a child device: Home Assistant's own rule."""
    areas, devices, entities = ar.async_get(hass), dr.async_get(hass), er.async_get(hass)
    garden, garage = areas.async_create("Garden"), areas.async_create("Garage")
    await changed(rig)
    entry = MockConfigEntry(domain="test")
    entry.add_to_hass(hass)
    parent = devices.async_get_or_create(
        config_entry_id=entry.entry_id, identifiers={("test", "strip")}, name="Strip"
    )
    child = devices.async_get_or_create_child(
        config_entry_id=entry.entry_id, identifiers={("test", "outlet")}, name="Outlet 1",
        parent_device_id=parent.id,
    )
    devices.async_update_device(parent.id, area_id=garden.id)
    outlet = entities.async_get_or_create(
        "switch", "test", "outlet", suggested_object_id="outlet", device_id=child.id, config_entry=entry,
        original_name="Relay", has_entity_name=True,
    )
    row = entity(await changed(rig), "switch.outlet")
    assert (row["ha_area_id"], row["ha_device_id"]) == (garden.id, child.id)
    devices.async_update_device(parent.id, area_id=garage.id)
    assert entity(await changed(rig), "switch.outlet")["ha_area_id"] == garage.id
    devices.async_update_child_device(child.id, area_id=garden.id)
    assert entity(await changed(rig), "switch.outlet")["ha_area_id"] == garden.id
    entities.async_update_entity(outlet.entity_id, area_id=garage.id)
    row = entity(await changed(rig), "switch.outlet")
    assert (row["ha_area_id"], row["ha_device_area_id"]) == (garage.id, garden.id)
    assert row["room_at_ms"] > 0 and "tags_at_ms" not in row


async def test_device_and_entity_label_names_follow_registry_changes(hass, rig) -> None:
    devices, labels = dr.async_get(hass), lr.async_get(hass)
    entry = MockConfigEntry(domain="test")
    entry.add_to_hass(hass)
    device = devices.async_get_or_create(config_entry_id=entry.entry_id, identifiers={("test", "lamp")})
    main, night = labels.async_create("Main"), labels.async_create("Night")
    devices.async_update_device(device.id, labels={main.label_id})
    er.async_get(hass).async_update_entity(
        "light.kitchen", device_id=device.id, labels={main.label_id, night.label_id}
    )
    row = entity(await changed(rig), "light.kitchen")
    assert row["labels"] == row["entity_labels"] == ["Main", "Night"]
    before = row["tags_at_ms"]
    labels.async_update(night.label_id, name="夜灯")
    row = entity(await changed(rig), "light.kitchen")
    assert row["labels"] == ["Main", "夜灯"]
    assert row["tags_at_ms"] > before
    er.async_get(hass).async_update_entity("light.kitchen", labels={night.label_id})
    row = entity(await changed(rig), "light.kitchen")
    assert row["entity_labels"] == ["夜灯"] and row["labels"] == ["Main", "夜灯"]
    labels.async_delete(main.label_id)
    labels.async_delete(night.label_id)
    row = entity(await changed(rig), "light.kitchen")
    assert "labels" not in row and row["entity_labels"] == []


async def test_labels_do_not_displace_devices_when_registry_is_full(hass, rig, monkeypatch) -> None:
    before = rig.last["entities"]
    budget = len(json_dumps(rig.last).encode()) + 150
    monkeypatch.setattr("custom_components.home3d.tunnel.REGISTRY_BYTES", budget)
    label = lr.async_get(hass).async_create("夜" * 180)
    er.async_get(hass).async_update_entity("light.kitchen", labels={label.label_id})
    assert (await changed(rig))["entities"] == [
        {key: value for key, value in row.items() if key != "entity_labels"} for row in before
    ]


async def test_rename_keeps_the_uid(hass, rig) -> None:
    uid = entity(rig.last, "lock.front")["uid"]
    er.async_get(hass).async_update_entity("lock.front", new_entity_id="lock.main", name="Main door")
    row = entity(await changed(rig), "lock.main")
    assert (row["uid"], row["name"]) == (uid, "Main door")
    assert row["name_at_ms"] > 0 and "room_at_ms" not in row and "tags_at_ms" not in row


async def test_entity_name_clock_survives_restart_and_reset(hass, rig) -> None:
    entities = er.async_get(hass)
    entity_id = "light.kitchen"
    name = "灯" * 255
    entities.async_update_entity(entity_id, name=name)
    row = entity(await changed(rig), entity_id)
    assert row["name"] == name
    await reload(rig)
    rig.last = await rig.backend.wait("registry.sync")
    assert entity(rig.last, entity_id) == row
    entities.async_update_entity(entity_id, name=None)
    reset = entity(await changed(rig), entity_id)
    assert reset["name"] == "Kitchen"
    assert reset["name_at_ms"] > row["name_at_ms"]


async def test_group_members(hass, rig) -> None:
    assert entity(rig.last, "cover.group")["members"] == ["cover.blind", "cover.garage"]
    assert "members" not in entity(rig.last, "cover.blind")
    # Members exist only in the state, so a change comes without any registry event
    hass.states.async_set("cover.group", "closed", {"entity_id": ["cover.blind"]})
    assert entity(await changed(rig), "cover.group")["members"] == ["cover.blind"]


async def test_group_stays_a_group_while_its_integration_loads(hass, rig) -> None:
    """Otherwise a restart would show it as a single device, with looser permissions."""
    hass.states.async_set("cover.group", "unavailable", {})
    await quiet(rig.backend, "registry.sync", 0.8)
    await reload(rig)
    sync = await rig.backend.wait("registry.sync")
    assert entity(sync, "cover.group")["members"] == ["cover.blind", "cover.garage"]
    assert sync["revision"] > rig.last["revision"]


async def test_overridden_garage_door_is_still_reported_as_one(hass, rig) -> None:
    er.async_get(hass).async_update_entity("cover.garage", device_class="blind")
    hass.states.async_set("cover.garage", "closed", {"device_class": "blind"})
    await quiet(rig.backend, "registry.sync", 0.8)
    er.async_get(hass).async_update_entity("cover.blind", device_class="gate")
    assert entity(await changed(rig), "cover.blind")["device_class"] == "gate"


async def test_disabled_and_removed_entities_disappear(hass, rig) -> None:
    entities = er.async_get(hass)
    entities.async_update_entity("light.hidden", disabled_by=er.RegistryEntryDisabler.USER)
    assert "light.hidden" not in {e["entity_id"] for e in (await changed(rig))["entities"]}
    entities.async_remove("switch.pump")
    assert "switch.pump" not in {e["entity_id"] for e in (await changed(rig))["entities"]}


async def test_limits(hass, rig, caplog) -> None:
    floors, areas = fr.async_get(hass), ar.async_get(hass)
    for number in range(MAX_FLOORS + 1):
        floor = floors.async_create(f"F{number}")
    for number in range(MAX_AREAS):
        areas.async_create(f"A{number}", floor_id=floor.floor_id)
    light = er.async_get(hass).async_update_entity(
        "light.kitchen", area_id=areas.async_get_area_by_name(f"A{MAX_AREAS - 1}").id
    )
    sync = await changed(rig, within=3)
    assert (len(sync["floors"]), len(sync["areas"])) == (MAX_FLOORS, MAX_AREAS)
    # What refers to something left out has no floor or area at all: the strict side
    assert all(a["ha_floor_id"] is None for a in sync["areas"])
    assert light.area_id and entity(sync, "light.kitchen")["ha_area_id"] is None
    assert "Left out" in caplog.text


@pytest.mark.parametrize("ack", ["none", "older"])
async def test_resent_until_acknowledged(hass, start, monkeypatch, ack) -> None:
    monkeypatch.setattr("custom_components.home3d.tunnel.REGISTRY_ACK_TIMEOUT", 0.6)
    rig = await start()
    rig.last = await rig.backend.wait("registry.sync")
    await quiet(rig.backend, "registry.sync", 0.9)  # acknowledged
    rig.backend.ack_registry = False
    fr.async_get(hass).async_create("1F")
    first = await changed(rig)
    if ack == "older":
        await rig.backend.send({"type": "registry.applied", "revision": first["revision"] - 1})
    assert await rig.backend.wait("registry.sync", timeout=1) == first
    fr.async_get(hass).async_create("2F")
    newest = await changed(rig)
    assert len(newest["floors"]) == 2
    assert await rig.backend.wait("registry.sync", timeout=1) == newest  # always the current one
    await rig.backend.send({"type": "registry.applied", "revision": newest["revision"]})
    await asyncio.sleep(0.05)
    rig.backend.inbox.clear()
    await quiet(rig.backend, "registry.sync", 0.9)


async def test_sent_again_after_every_login(rig) -> None:
    await rig.backend.ws.close()
    assert await rig.backend.wait("registry.sync") == rig.last  # nothing changed, same revision


async def test_presence_option(hass, start) -> None:
    rig = await start()
    first = {e["entity_id"] for e in (await rig.backend.wait("registry.sync"))["entities"]}
    assert "person.someone" not in first
    flow = await hass.config_entries.options.async_init(rig.entry.entry_id)
    assert flow["step_id"] == "init"
    await hass.config_entries.options.async_configure(flow["flow_id"], {"share_presence": True})
    await hass.async_block_till_done()
    second = {e["entity_id"] for e in (await rig.backend.wait("registry.sync"))["entities"]}
    assert second == first | {"person.someone"}
    assert "button.homelink" not in second


async def test_direct_field_times_survive_rename_and_reload(hass, rig):
    entities, devices = er.async_get(hass), dr.async_get(hass)
    entry = MockConfigEntry(domain="test")
    entry.add_to_hass(hass)
    device = devices.async_get_or_create(config_entry_id=entry.entry_id, identifiers={("test", "clock")})
    label = lr.async_get(hass).async_create("Direct")
    entities.async_update_entity("light.kitchen", device_id=device.id, labels={label.label_id})
    first = entity(await changed(rig), "light.kitchen")
    inherited = lr.async_get(hass).async_create("Inherited")
    devices.async_update_device(device.id, labels={inherited.label_id})
    entities.async_update_entity("light.kitchen", new_entity_id="light.renamed")
    second = entity(await changed(rig), "light.renamed")
    assert second["labels"] == ["Direct", "Inherited"] and second["entity_labels"] == ["Direct"]
    assert second["tags_at_ms"] == first["tags_at_ms"]
    assert second["room_at_ms"] == first["room_at_ms"]
    await reload(rig)
    third = entity(await rig.backend.wait("registry.sync"), "light.renamed")
    assert third == second
