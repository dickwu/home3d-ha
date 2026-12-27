"""Manager-only signed grouping sync through the real tunnel and HA registries."""

from __future__ import annotations

import json
import secrets
import time
from pathlib import Path

import pytest
from homeassistant.helpers import (
    area_registry as ar,
    device_registry as dr,
    entity_registry as er,
    floor_registry as fr,
    label_registry as lr,
)
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.home3d.signing import DOMAIN_COMMAND, DOMAIN_GROUPING

from .conftest import OWNER, RESIDENT, member, members, quiet, reload
from .test_registry import entity


@pytest.fixture
async def rig(start):
    rig = await start(policy_members=members(admin=member("admin", "resident")))
    rig.last = await rig.backend.wait("registry.sync")
    return rig


def command(rig, field="room", **kwargs):
    row = entity(rig.last, "light.kitchen")
    return {
        "actor": OWNER, "device_id": rig.owner.device_id,
        "link_id": rig.backend.link_id, "tunnel_epoch": rig.backend.epoch,
        "policy_epoch": 5, "command_id": secrets.token_hex(10),
        "expires_at": int(time.time()) + 60, "at_ms": int(time.time() * 1000),
        "field": field, "entity_id": row["entity_id"], "uid": row["uid"],
        "ha_device_id": row["ha_device_id"],
        "room": {"name": "Dining", "floor_name": "Ground", "ha_area_id": None, "ha_floor_id": None},
    } | kwargs


async def submit(rig, body):
    await rig.backend.send({"type": "grouping.execute", "command": rig.backend.env(DOMAIN_GROUPING, body)})
    return await rig.backend.wait("grouping.result", command_id=body["command_id"])


async def test_entity_move_creates_area_and_floor_once(hass, rig):
    body = command(rig)
    result = await submit(rig, body)
    assert result["status"] == "applied"
    room = ar.async_get(hass).async_get_area_by_name("Dining")
    assert room.floor_id == fr.async_get(hass).async_get_floor_by_name("Ground").floor_id
    assert er.async_get(hass).async_get("light.kitchen").area_id == room.id
    row = entity(await rig.backend.wait("registry.sync"), "light.kitchen")
    assert row["room_at_ms"] == body["at_ms"] and row["ha_area_id"] == room.id
    [directory] = Path(hass.config.path("home3d-backups")).iterdir()
    assert json.loads((directory / "core.floor_registry").read_bytes())["data"]["floors"] == []
    assert await submit(rig, body) == result
    assert (await submit(rig, command(rig)))["status"] == "applied"
    assert len(list(ar.async_get(hass).async_list_areas())) == 2
    assert len(list(fr.async_get(hass).async_list_floors())) == 1
    assert list(directory.parent.iterdir()) == [directory]


async def test_device_move_and_entity_only_override(hass, rig):
    entry = MockConfigEntry(domain="test")
    entry.add_to_hass(hass)
    device = dr.async_get(hass).async_get_or_create(
        config_entry_id=entry.entry_id, identifiers={("test", "lamp")}
    )
    entities = er.async_get(hass)
    for entity_id in ("light.kitchen", "light.hidden"):
        entities.async_update_entity(entity_id, device_id=device.id, area_id=None)
    floor = fr.async_get(hass).async_create("Ground")
    rig.last = await rig.backend.wait("registry.sync")
    body = command(rig, actor="admin")
    assert (await submit(rig, body))["status"] == "applied"
    area = ar.async_get(hass).async_get_area_by_name("Dining")
    assert area.floor_id == floor.floor_id
    assert dr.async_get(hass).async_get(device.id).area_id == area.id
    assert entities.async_get("light.kitchen").area_id is None
    assert entity(await rig.backend.wait("registry.sync"), "light.hidden")["room_at_ms"] == body["at_ms"]
    # A direct entity area equal to the device area is still an override.
    entities.async_update_entity("light.kitchen", area_id=area.id)
    rig.last = await rig.backend.wait("registry.sync")
    row = entity(rig.last, "light.kitchen")
    assert row["entity_only"] is True and row["ha_device_id"] == device.id
    assert (await submit(rig, command(rig)))["error"] == "not_visible"
    tag = command(rig, "tags", add=["Kitchen"], remove=[])
    assert (await submit(rig, tag))["status"] == "applied"
    await rig.backend.wait("registry.sync")
    hall = ar.async_get(hass).async_get_area_by_name("Hall")
    change = command(rig, ha_device_id=None, room={"ha_area_id": hall.id, "name": "Old Hall"})
    assert (await submit(rig, change))["status"] == "applied"
    assert entities.async_get("light.kitchen").area_id == hall.id
    assert dr.async_get(hass).async_get(device.id).area_id == area.id
    await rig.backend.wait("registry.sync")
    dr.async_get(hass).async_update_device(device.id, area_id=hall.id)
    after = entity(await rig.backend.wait("registry.sync"), "light.kitchen")
    assert after["room_at_ms"] == change["at_ms"] and after["tags_at_ms"] == tag["at_ms"]


async def test_entity_tag_delta_and_late_delivery(hass, rig):
    entities, labels = er.async_get(hass), lr.async_get(hass)
    old = command(rig, "tags", add=["Too late"], remove=[])
    old["at_ms"] -= 1000
    keep = labels.async_create("Keep")
    entities.async_update_entity("light.kitchen", labels={keep.label_id})
    assert (await submit(rig, old))["status"] == "superseded"
    assert labels.async_get_label_by_name("Too late") is None
    await rig.backend.wait("registry.sync")
    move = command(rig, at_ms=old["at_ms"])
    assert (await submit(rig, move))["status"] == "applied"  # independent field
    await rig.backend.wait("registry.sync")
    add = command(rig, "tags", add=["夜灯"], remove=[])
    result = await submit(rig, add)
    assert result["status"] == "applied"
    row = entity(await rig.backend.wait("registry.sync"), "light.kitchen")
    assert row["tags_at_ms"] == add["at_ms"] and row["entity_labels"] == ["Keep", "夜灯"]
    remove = command(rig, "tags", add=[], remove=["夜灯"])
    assert (await submit(rig, remove))["status"] == "applied"
    assert labels.async_get_label_by_name("夜灯")
    assert entities.async_get("light.kitchen").labels == {keep.label_id}
    await reload(rig)
    await rig.backend.wait("policy.applied")
    add["tunnel_epoch"] = rig.backend.epoch
    assert await submit(rig, add) == result
    assert entities.async_get("light.kitchen").labels == {keep.label_id}


async def test_forced_pull_is_read_only(hass, rig):
    result = await submit(rig, command(rig, "pull"))
    assert result["status"] == "applied"
    assert await rig.backend.wait("registry.sync") == rig.last
    assert not Path(hass.config.path("home3d-backups")).exists()


@pytest.mark.parametrize(("over", "error"), [
    ({"actor": RESIDENT}, "forbidden"),
    ({"actor": RESIDENT, "field": "pull"}, "forbidden"),
    ({"policy_epoch": 4}, "stale_policy"),
    ({"entity_id": "light.hidden"}, "not_visible"),
    ({"uid": "replacement"}, "not_visible"),
    ({"ha_device_id": "wrong"}, "not_visible"),
    ({"field": "hide"}, "bad_request"),
    ({"expires_at": 9999999999}, "bad_request"),
])
async def test_refuse_invalid_commands(hass, rig, over, error):
    result = await submit(rig, command(rig, **over))
    assert result["status"] == "rejected" and result["error"] == error
    assert not ar.async_get(hass).async_get_area_by_name("Dining")


async def test_bad_envelope_epoch_and_expiry(hass, rig):
    for domain, body in (
        (DOMAIN_COMMAND, command(rig)), (DOMAIN_GROUPING, command(rig, tunnel_epoch=0)),
        (DOMAIN_GROUPING, command(rig, expires_at=1)),
    ):
        await rig.backend.send({"type": "grouping.execute", "command": rig.backend.env(domain, body)})
    await quiet(rig.backend, "grouping.result")
    assert not Path(hass.config.path("home3d-backups")).exists()


async def test_remote_disabled_and_rate_limit(hass, rig, monkeypatch):
    monkeypatch.setattr("custom_components.home3d.tunnel.GROUPING_PER_MINUTE", 1)
    await rig.engine.async_set_remote_access(False)
    assert (await submit(rig, command(rig)))["error"] == "forbidden"
    await rig.engine.async_set_remote_access(True)
    assert (await submit(rig, command(rig, "name", name="Limited")))["error"] == "rate_limited"
    assert not Path(hass.config.path("home3d-backups")).exists()


async def test_backup_failure_blocks_mutations(hass, rig, monkeypatch):
    def fail(*_args):
        raise OSError("disk full")

    monkeypatch.setattr("custom_components.home3d.registry_backup._save", fail)
    assert (await submit(rig, command(rig)))["error"] == "backup_failed"
    assert not ar.async_get(hass).async_get_area_by_name("Dining")
    rename = command(rig, "name", name="Blocked")
    assert (await submit(rig, rename))["error"] == "backup_failed"
    assert er.async_get(hass).async_get("light.kitchen").name is None


async def test_ha_refusal_has_safe_replayable_error(hass, rig, monkeypatch):
    def fail(*_args, **_kwargs):
        raise ValueError("private details")

    monkeypatch.setattr(er.EntityRegistry, "async_update_entity", fail)
    body = command(rig)
    result = await submit(rig, body)
    assert result == {"type": "grouping.result", "command_id": body["command_id"],
                      "status": "rejected", "error": "registry_rejected"}
    assert await submit(rig, body) == result


async def test_policy_changes_during_backup_allow_retry_only_after_new_policy(hass, rig, monkeypatch):
    from custom_components.home3d.registry_backup import RegistryBackup

    original = RegistryBackup.async_ensure

    async def change_policy(self):
        await original(self)
        policy = rig.backend.policy(6, members())
        await rig.backend.send({"type": "policy.push", "policy": policy})
        await rig.backend.wait("policy.applied", policy_epoch=6)

    body = command(rig)
    with monkeypatch.context() as context:
        context.setattr(RegistryBackup, "async_ensure", change_policy)
        assert (await submit(rig, body))["error"] == "stale_policy"
    assert not ar.async_get(hass).async_get_area_by_name("Dining")
    body["policy_epoch"] = 6
    assert (await submit(rig, body))["status"] == "applied"


async def test_revoked_device_cannot_change_grouping(hass, rig):
    revocations = rig.backend.revocations(1, [rig.owner.device_id], [])
    await rig.backend.send({"type": "revocations.push", "revocations": revocations})
    assert (await submit(rig, command(rig)))["error"] == "revoked"
    assert not Path(hass.config.path("home3d-backups")).exists()


async def test_entity_name_write_reset_and_replay(hass, rig):
    entity_id = "light.kitchen"
    entities = er.async_get(hass)
    original = entity(rig.last, entity_id)
    body = command(rig, "name", name="玄关灯", actor="admin")
    result = await submit(rig, body)
    assert result["status"] == "applied"
    [backup] = Path(hass.config.path("home3d-backups")).iterdir()
    saved = json.loads((backup / "core.entity_registry").read_bytes())["data"]
    assert entity(saved, entity_id)["name"] is None
    row = entity(await rig.backend.wait("registry.sync"), entity_id)
    assert row["name"] == entities.async_get(entity_id).name == "玄关灯"
    assert row["name_at_ms"] == body["at_ms"]
    assert row["uid"] == original["uid"] and row["ha_area_id"] == original["ha_area_id"]
    assert "tags_at_ms" not in row and "room_at_ms" not in row
    reset = command(rig, "name", name=None)
    assert (await submit(rig, reset))["status"] == "applied"
    restored = entity(await rig.backend.wait("registry.sync"), entity_id)
    assert restored["name"] == original["name"] and restored["name_at_ms"] == reset["at_ms"]
    await reload(rig)
    await rig.backend.wait("policy.applied")
    body["tunnel_epoch"] = rig.backend.epoch
    assert await submit(rig, body) == result
    assert entities.async_get(entity_id).name is None


async def test_ha_name_wins_over_older_rename_only(hass, rig):
    entities = er.async_get(hass)
    old = command(rig, "name", name="Too late", at_ms=int(time.time() * 1000) - 1000)
    entities.async_update_entity("light.kitchen", name="Newer")
    assert (await submit(rig, old))["status"] == "superseded"
    row = entity(await rig.backend.wait("registry.sync"), "light.kitchen")
    assert row["name"] == "Newer" and row["name_at_ms"] > old["at_ms"]
    tags = command(rig, "tags", add=["Keep"], remove=[], at_ms=old["at_ms"])
    assert (await submit(rig, tags))["status"] == "applied"
    after = entity(await rig.backend.wait("registry.sync"), "light.kitchen")
    assert after["name_at_ms"] == row["name_at_ms"] and after["entity_labels"] == ["Keep"]


@pytest.mark.parametrize(("over", "error"), [
    ({}, "bad_request"),
    ({"name": ""}, "bad_request"),
    ({"name": " "}, "bad_request"),
    ({"name": True}, "bad_request"),
    ({"name": " test "}, "bad_request"),
    ({"name": "a\nb"}, "bad_request"),
    ({"name": "a" * 256}, "bad_request"),
    ({"name": "a\0b"}, "bad_request"),
    ({"name": "New", "actor": RESIDENT}, "forbidden"),
    ({"name": "New", "uid": "replaced"}, "not_visible"),
])
async def test_name_requires_an_explicit_valid_override_and_authority(hass, rig, over, error):
    result = await submit(rig, command(rig, "name", **over))
    assert result["status"] == "rejected" and result["error"] == error
    assert er.async_get(hass).async_get("light.kitchen").name is None
