"""HA-loop implementation of scoped grouping commands. Only the signed tunnel calls this."""

from __future__ import annotations

import logging
import time
import unicodedata
from typing import Any

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import (
    area_registry as ar,
    device_registry as dr,
    entity_registry as er,
    floor_registry as fr,
    label_registry as lr,
)

from .const import MAX_AREAS, MAX_FLOORS
from .registry_backup import RegistryBackup
from .signing import SignatureError
from .state_mirror import MAX_ENTITY_NAME, StateMirror

_LOGGER = logging.getLogger(__name__)


def _name(value: Any, limit: int = 255) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit or "\0" in value:
        raise SignatureError("bad_request")
    return value


def _tags(body: dict[str, Any], key: str) -> set[str]:
    values = body.get(key)
    if not isinstance(values, list) or len(values) > 32:
        raise SignatureError("bad_request")
    return {_name(value, 64) for value in values}


@callback
def _area(hass: HomeAssistant, room: dict[str, Any]) -> str:
    areas = ar.async_get(hass)
    if (area_id := room.get("ha_area_id")) is not None:
        if not areas.async_get_area(_name(area_id)):
            raise SignatureError("registry_rejected")
        return area_id
    name = _name(room.get("name"))
    if area := areas.async_get_area_by_name(name):
        return area.id
    if len(list(areas.async_list_areas())) >= MAX_AREAS:
        raise SignatureError("registry_rejected")
    floors = fr.async_get(hass)
    floor_id = room.get("ha_floor_id")
    if floor_id is not None:
        if not floors.async_get_floor(_name(floor_id)):
            raise SignatureError("registry_rejected")
    elif room.get("floor_name") is not None:
        floor_name = _name(room["floor_name"])
        floor = floors.async_get_floor_by_name(floor_name)
        if not floor:
            if len(list(floors.async_list_floors())) >= MAX_FLOORS:
                raise SignatureError("registry_rejected")
            floor = floors.async_create(floor_name)
        floor_id = floor.floor_id
    return areas.async_create(name, floor_id=floor_id).id


@callback
def _move(hass: HomeAssistant, entry: er.RegistryEntry, body: dict[str, Any]) -> None:
    room = body.get("room")
    if not isinstance(room, dict) or "ha_device_id" not in body:
        raise SignatureError("bad_request")
    if (device_id := body["ha_device_id"]) is None:
        er.async_get(hass).async_update_entity(entry.entity_id, area_id=_area(hass, room))
        return
    devices = dr.async_get(hass)
    if device_id != entry.device_id or not (device := devices.async_get(device_id)):
        raise SignatureError("not_visible")
    area_id = _area(hass, room)
    if isinstance(device, dr.ChildDeviceEntry):
        updated = devices.async_update_child_device(device_id, area_id=area_id)
    else:
        updated = devices.async_update_device(device_id, area_id=area_id)
    if not updated or updated.area_id != area_id:
        raise SignatureError("registry_rejected")


@callback
def _label(hass: HomeAssistant, entry: er.RegistryEntry, body: dict[str, Any]) -> None:
    add, remove = _tags(body, "add"), _tags(body, "remove")
    if add & remove:
        raise SignatureError("bad_request")
    labels = lr.async_get(hass)
    ids = set(entry.labels)
    for name in remove:
        if label := labels.async_get_label_by_name(name):
            ids.discard(label.label_id)
    for name in sorted(add):
        label = labels.async_get_label_by_name(name) or labels.async_create(name)
        ids.add(label.label_id)
    if ids != entry.labels:
        er.async_get(hass).async_update_entity(entry.entity_id, labels=ids)


@callback
def _rename(hass: HomeAssistant, entry: er.RegistryEntry, body: dict[str, Any]) -> None:
    # Only an explicit null removes the override. Missing input must never reset it.
    if "name" not in body:
        raise SignatureError("bad_request")
    name = body["name"]
    if name is not None:
        name = _name(name, MAX_ENTITY_NAME)
        if name != name.strip() or any(unicodedata.category(c) == "Cc" for c in name):
            raise SignatureError("bad_request")
    if name != entry.name:
        er.async_get(hass).async_update_entity(entry.entity_id, name=name)


class RegistryWriter:
    """Back up before mutations and re-read the live target after every await."""

    def __init__(self, hass: HomeAssistant, mirror: StateMirror) -> None:
        self.hass = hass
        self.mirror = mirror
        self.backup = RegistryBackup(hass)

    async def async_prepare(self, body: dict[str, Any]) -> None:
        if body["field"] != "pull":
            try:
                await self.backup.async_ensure()
            except Exception as exc:
                _LOGGER.exception("Home3D registry backup failed, refusing grouping change")
                raise SignatureError("backup_failed") from exc
        self.mirror.async_refresh_now(pending_only=body["field"] != "pull")

    async def async_apply(self, body: dict[str, Any]) -> str:
        # The worker rechecks the current policy after async_prepare. Nothing
        # below yields between checking the live target and performing the write.
        field = body["field"]
        entity_id = body["entity_id"]
        self.mirror.async_refresh_now(pending_only=True)
        if time.time() >= body["expires_at"]:
            raise SignatureError("expired")
        info = self.mirror.catalog.get(entity_id)
        entry = er.async_get(self.hass).async_get(entity_id)
        if not info or not entry or info.uid != body.get("uid") or entry.id != info.uid:
            raise SignatureError("not_visible")
        match field:
            case "room":
                stamp, mutate = info.room, _move
            case "tags":
                stamp, mutate = info.tags, _label
            case "name":
                stamp, mutate = info.name_stamp, _rename
            case _:
                raise SignatureError("bad_request")
        if stamp and stamp[0] > body["at_ms"]:
            return "superseded"
        expected = None if field == "room" and info.entity_only else info.device_id
        if "ha_device_id" not in body or body["ha_device_id"] != expected:
            raise SignatureError("not_visible")
        self.mirror.async_grouping_write(
            entity_id, field, body["at_ms"], lambda: mutate(self.hass, entry, body)
        )
        return "applied"
