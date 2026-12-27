"""What Home3D knows about Home Assistant: the registry snapshot and a coalescing copy of the states.

HA's loop only does dict/set writes here. Everything expensive (filtering, JSON, sockets) happens
on the Home3D worker thread.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from homeassistant.const import EVENT_STATE_CHANGED
from homeassistant.core import CALLBACK_TYPE, Event, HomeAssistant, State, callback
from homeassistant.helpers import (
    area_registry as ar,
    device_registry as dr,
    entity_registry as er,
    floor_registry as fr,
    label_registry as lr,
)
from homeassistant.helpers.event import async_call_later
from homeassistant.helpers.json import json_dumps

from .const import DOMAIN, MAX_AREAS, MAX_FLOORS, MAX_MIRRORED_ENTITIES, REGISTRY_DEBOUNCE
from .events import NO_STATE, EventDetector, is_logged
from .policy import DENIED_ATTRIBUTES

_LOGGER = logging.getLogger(__name__)

STATE_ONLY_DOMAINS = frozenset({"fan", "media_player"})
DOMAINS = STATE_ONLY_DOMAINS | frozenset(
    {
        "light",
        "switch",
        "input_boolean",
        "climate",
        "cover",
        "lock",
        "alarm_control_panel",
        "sensor",
        "binary_sensor",
    }
)
PRESENCE_DOMAINS = frozenset({"camera", "person", "device_tracker"})  # only with the option on
GUARDED_COVERS = frozenset({"garage", "gate", "door"})
GROUP_ATTRIBUTES = ("entity_id", "group_entities")
MAX_NAME = 200
MAX_ENTITY_NAME = 255
type Stamp = tuple[int, str | None]


@dataclass(frozen=True, slots=True)
class FloorInfo:
    floor_id: str
    name: str
    level: int | None

    def row(self) -> dict[str, Any]:
        return {"ha_floor_id": self.floor_id, "name": self.name, "level": self.level}


@dataclass(frozen=True, slots=True)
class AreaInfo:
    area_id: str
    name: str
    floor_id: str | None

    def row(self) -> dict[str, Any]:
        return {"ha_area_id": self.area_id, "name": self.name, "ha_floor_id": self.floor_id}


@dataclass(frozen=True, slots=True)
class EntityInfo:
    entity_id: str
    uid: str
    name: str
    area_id: str | None
    device_id: str | None
    device_class: str | None
    members: tuple[str, ...] | None
    # Fields with compare=False are local and do not trigger a new revision.
    area: str = field(compare=False)
    device_classes: frozenset[str] = field(compare=False)
    ha_floor_id: str | None = field(default=None, compare=False)
    floor: str | None = field(default=None, compare=False)
    device_area_id: str | None = None
    labels: tuple[str, ...] = ()
    entity_labels: tuple[str, ...] = ()
    entity_only: bool = False
    room: Stamp | None = None
    tags: Stamp | None = None
    name_stamp: Stamp | None = None

    def row(self, *, grouping: bool = True) -> dict[str, Any]:
        row: dict[str, Any] = {
            "uid": self.uid, "entity_id": self.entity_id, "name": self.name,
            "device_class": self.device_class, "ha_area_id": self.area_id,
            "ha_device_id": self.device_id,
        }
        # A direct HA override must keep its entity target even if optional
        # grouping hints have to be dropped to fit the frame.
        if self.entity_only:
            row["entity_only"] = True
        if grouping and self.device_area_id and self.device_area_id != self.area_id:
            row["ha_device_area_id"] = self.device_area_id
        if grouping and self.labels:
            row["labels"] = list(self.labels)
        if grouping:
            # [] also clears labels removed while the integration was unloaded.
            row["entity_labels"] = list(self.entity_labels)
            for key, stamp in (("room", self.room), ("tags", self.tags), ("name", self.name_stamp)):
                if stamp:
                    row[f"{key}_at_ms"] = stamp[0]
                    if stamp[1]:
                        row[f"{key}_actor"] = stamp[1]
        if self.members is not None:
            row["members"] = list(self.members)
        return row


@dataclass(frozen=True, slots=True)
class Registry:
    """One ``registry.sync``. Never changed after creation, so the worker can read it freely."""

    revision: int
    floors: tuple[FloorInfo, ...]
    areas: tuple[AreaInfo, ...]
    entities: tuple[EntityInfo, ...]

    def field_times(self) -> dict[str, Any]:
        """Keep event times across restarts only while the corresponding values match."""
        return {
            e.uid: {
                "area_id": e.area_id, "entity_only": e.entity_only, "room": e.room,
                "entity_labels": list(e.entity_labels), "tags": e.tags,
                "name": e.name, "name_stamp": e.name_stamp,
            }
            for e in self.entities if e.room or e.tags or e.name_stamp
        }

    def same_content(self, other: Registry) -> bool:
        return (self.floors, self.areas, self.entities) == (
            other.floors, other.areas, other.entities
        )


@dataclass(frozen=True, slots=True)
class EntityView:
    """What the sensitivity rules look at."""

    entity_id: str
    state: str
    attributes: Mapping[str, Any]
    device_classes: frozenset[str]

    @property
    def group_members(self) -> tuple[str, ...]:
        return _group_members(self.attributes) or ()


def _domain(entity_id: str) -> str:
    return entity_id.partition(".")[0]


def _group_members(attributes: Mapping[str, Any]) -> tuple[str, ...] | None:
    """None if this is not a group. The attribute was renamed over time, so read both."""
    found: list[str] | None = None
    for key in GROUP_ATTRIBUTES:
        value = attributes.get(key)
        if isinstance(value, str):
            found = [*(found or []), value]
        elif isinstance(value, (list, tuple, set, frozenset)):
            ordered = value if isinstance(value, (list, tuple)) else sorted(value, key=str)
            found = [*(found or []), *(str(item) for item in ordered)]
    return None if found is None else tuple(dict.fromkeys(found))


@callback
def _device_classes(entry: er.RegistryEntry | None, state: State | None) -> frozenset[str]:
    """Union of every source: overriding the class in the UI must not hide a garage door."""
    values = [state.attributes.get("device_class") if state else None]
    if entry:
        values += [entry.device_class, entry.original_device_class]
    return frozenset(str(v) for v in values if v)


@callback
def _reported_class(
    entry: er.RegistryEntry, state: State | None, classes: frozenset[str]
) -> str | None:
    """The one class the backend sees. A cover that anybody calls a garage door is one."""
    if _domain(entry.entity_id) == "cover" and (guarded := classes & GUARDED_COVERS):
        return min(guarded)
    value = entry.device_class or entry.original_device_class
    if not value and state:
        value = state.attributes.get("device_class")
    return str(value) if value else None


@callback
def async_live_view(hass: HomeAssistant, entity_id: str) -> EntityView | None:
    """Authoritative view, HA loop only. None for entities Home3D must not touch."""
    state = hass.states.get(entity_id)
    entry = er.async_get(hass).async_get(entity_id)
    if state is None or (entry is not None and entry.platform == DOMAIN):
        return None
    return EntityView(entity_id, state.state, state.attributes, _device_classes(entry, state))


class Listener(Protocol):
    """What the mirror tells the engine, on HA's loop."""

    def async_registry_changed(self) -> None: ...

    def async_event(self, row: dict[str, Any]) -> None: ...


class StateMirror:
    def __init__(
        self,
        hass: HomeAssistant,
        listener: Listener,
        *,
        presence: bool,
        alarm_code_entities: Iterable[str] = (),
    ) -> None:
        self._hass = hass
        self._listener = listener
        self._domains = DOMAINS | PRESENCE_DOMAINS if presence else DOMAINS
        self._alarm_code_entities: frozenset[str] = frozenset(alarm_code_entities)
        self._detector = EventDetector(hass)
        self._unsubs: list[CALLBACK_TYPE] = []
        self._refresh_unsub: CALLBACK_TYPE | None = None
        self._lock = threading.Lock()
        self._dirty: set[str] = set()
        # Per-field event times, captured before coalescing the registry refresh.
        self._changes: dict[tuple[str, str], Stamp] = {}
        self._app_stamp: Stamp | None = None
        self.saved_times: dict[str, Any] = {}
        self._previous: dict[str, EntityInfo] = {}
        self._states: dict[str, State] = {}
        self._next_revision = 1
        self._left_out: tuple[int, ...] = (0, 0, 0)
        self._bad_rows: set[str] = set()
        self.catalog: dict[str, EntityInfo] = {}
        self.registry = Registry(0, (), (), ())
        # uid -> last known members. A group has no member list until its integration has loaded, and
        # a group that looks like a single light would get looser permissions.
        self.groups: dict[str, list[str]] = {}

    # --- HA loop ------------------------------------------------------------------

    @callback
    def async_start(self, first_revision: int, groups: Mapping[str, list[str]]) -> None:
        """``first_revision`` must be higher than any revision used before."""
        self._next_revision = first_revision
        self.groups = dict(groups)
        self._async_refresh()
        bus = self._hass.bus
        self._unsubs = [
            bus.async_listen(
                EVENT_STATE_CHANGED, self._async_state_changed, event_filter=self._async_filter
            ),
            bus.async_listen(er.EVENT_ENTITY_REGISTRY_UPDATED, self._async_registry_changed),
            bus.async_listen(dr.EVENT_DEVICE_REGISTRY_UPDATED, self._async_registry_changed),
            bus.async_listen(ar.EVENT_AREA_REGISTRY_UPDATED, self._async_registry_changed),
            bus.async_listen(fr.EVENT_FLOOR_REGISTRY_UPDATED, self._async_registry_changed),
            bus.async_listen(lr.EVENT_LABEL_REGISTRY_UPDATED, self._async_registry_changed),
        ]

    @callback
    def async_stop(self) -> None:
        for unsub in self._unsubs:
            unsub()
        self._unsubs = []
        if self._refresh_unsub:
            self._refresh_unsub()
            self._refresh_unsub = None

    @callback
    def _async_filter(self, data: Mapping[str, Any]) -> bool:
        return data["entity_id"] in self.catalog

    @callback
    def _async_state_changed(self, event: Event[Any]) -> None:
        entity_id, new = event.data["entity_id"], event.data["new_state"]
        info = self.catalog[entity_id]
        if new is None:
            self._states.pop(entity_id, None)
        else:
            old = self._states.get(entity_id)
            self._states[entity_id] = new
            if old is None or old.attributes is not new.attributes:
                self._async_check_attributes(info, new)
            if is_logged(_domain(entity_id), info.device_class) and (
                row := self._detector.async_check(entity_id, info.uid, new)
            ):
                self._listener.async_event(row)
        with self._lock:
            self._dirty.add(entity_id)

    @callback
    def _async_check_attributes(self, info: EntityInfo, new: State) -> None:
        """Group members and, for some integrations, the device class exist only in the state."""
        if new.state in NO_STATE:
            return
        device_class = new.attributes.get("device_class")
        if _group_members(new.attributes) != info.members or (
            device_class and str(device_class) not in info.device_classes
        ):
            self._async_schedule_refresh()

    @callback
    def _async_registry_changed(self, event: Event[Any]) -> None:
        data = event.data
        stamp = self._app_stamp or (int(event.time_fired_timestamp * 1000), event.context.user_id)
        if data["action"] == "update":
            if event.event_type == lr.EVENT_LABEL_REGISTRY_UPDATED:
                self._changes["label", data["label_id"]] = stamp
            elif event.event_type in (er.EVENT_ENTITY_REGISTRY_UPDATED, dr.EVENT_DEVICE_REGISTRY_UPDATED):
                key = data.get("entity_id") or data["device_id"]
                if "area_id" in data["changes"] or "device_id" in data["changes"]:
                    self._changes["room", key] = stamp
                if event.event_type == er.EVENT_ENTITY_REGISTRY_UPDATED and "labels" in data["changes"]:
                    self._changes["tags", key] = stamp
                if "name" in data["changes"] and event.event_type == er.EVENT_ENTITY_REGISTRY_UPDATED:
                    self._changes["name", key] = stamp
                elif {"original_name", "name", "name_by_user"} & data["changes"].keys():
                    self._changes["computed_name", key] = stamp
        self._async_schedule_refresh()

    @callback
    def async_refresh_now(self, *, pending_only: bool = False) -> None:
        """Full pull, or flush the debounce window before a conflict check."""
        if self._refresh_unsub:
            self._refresh_unsub()
        elif pending_only:
            return
        self._async_refresh()

    @callback
    def async_grouping_write(
        self, entity_id: str, field_name: str, at_ms: int, write: Callable[[], None]
    ) -> None:
        # HA fires registry callbacks synchronously. Keep the original App
        # timestamp even for siblings inheriting the same physical device area.
        self._app_stamp = (at_ms, None)
        try:
            write()
            self._changes[field_name, entity_id] = self._app_stamp
        finally:
            self._app_stamp = None
            self.async_refresh_now()

    @callback
    def _async_schedule_refresh(self) -> None:
        """Counted from the first change, so a steady stream of changes can't postpone it."""
        if self._refresh_unsub is None:
            self._refresh_unsub = async_call_later(
                self._hass, REGISTRY_DEBOUNCE, self._async_refresh
            )

    @callback
    def _async_refresh(self, _now: Any = None) -> None:
        self._refresh_unsub = None
        all_floors = list(fr.async_get(self._hass).async_list_floors())
        floors = {
            floor.floor_id: FloorInfo(floor.floor_id, floor.name[:MAX_NAME], floor.level)
            for floor in all_floors[:MAX_FLOORS]
        }
        all_areas = list(ar.async_get(self._hass).async_list_areas())
        areas = {
            area.id: AreaInfo(
                area.id, area.name[:MAX_NAME], area.floor_id if area.floor_id in floors else None
            )
            for area in all_areas[:MAX_AREAS]
        }
        catalog: dict[str, EntityInfo] = {}
        states: dict[str, State] = {}
        entities_left_out = 0
        for entry in er.async_get(self._hass).entities.values():
            if (
                entry.disabled_by
                or entry.platform == DOMAIN
                or _domain(entry.entity_id) not in self._domains
            ):
                continue
            if len(catalog) >= MAX_MIRRORED_ENTITIES:
                entities_left_out += 1
                continue
            state = self._hass.states.get(entry.entity_id)
            catalog[entry.entity_id] = self._async_entity(entry, state, areas, floors)
            if state:
                states[entry.entity_id] = state
        self._warn_left_out(
            len(all_floors) - len(floors), len(all_areas) - len(areas), entities_left_out
        )
        self._previous = {e.uid: e for e in catalog.values()}
        self.saved_times.clear()
        self._changes.clear()
        self._async_install(floors, areas, catalog, states)

    @callback
    def _async_entity(
        self,
        entry: er.RegistryEntry,
        state: State | None,
        areas: Mapping[str, AreaInfo],
        floors: Mapping[str, FloorInfo],
    ) -> EntityInfo:
        # HA's own rule: entity, else its device, else the parent of a child device.
        area = areas.get(er.async_get_effective_area_id(self._hass, entry) or "")
        # Grouping prefers the device area. Never replace the area used for floor checks.
        device = dr.async_get(self._hass).async_get(entry.device_id) if entry.device_id else None
        device_area = dr.async_get_effective_area_id(self._hass, device) if device else None
        label_ids = entry.labels | device.labels if device else entry.labels
        labels = lr.async_get(self._hass)
        names = {label.name[:MAX_NAME] for key in label_ids if (label := labels.async_get_label(key))}
        own_names = {
            label.name[:MAX_NAME] for key in entry.labels if (label := labels.async_get_label(key))
        }
        direct = tuple(sorted(own_names)[:32])
        entity_only = bool(entry.device_id and entry.area_id)
        area_id = area.area_id if area else None
        previous = self._previous.get(entry.id)
        full_name = er.async_get_full_entity_name(self._hass, entry)
        name = (full_name or entry.entity_id.partition(".")[2].replace("_", " "))[:MAX_ENTITY_NAME]
        name_stamp = previous.name_stamp if previous else None
        room = previous.room if previous else None
        tags = previous.tags if previous else None
        if saved := self.saved_times.get(entry.id):
            if saved["room"] and saved["area_id"] == area_id and saved["entity_only"] == entity_only:
                room = tuple(saved["room"])
            if saved["tags"] and tuple(saved["entity_labels"]) == direct:
                tags = tuple(saved["tags"])
            if saved.get("name_stamp") and saved["name"] == name:
                name_stamp = tuple(saved["name_stamp"])

        # Inherited device labels are display hints. Their edits must never
        # invalidate a queued change to the entity's own labels.
        room_events = [self._changes.get(("room", entry.entity_id))]
        if device and entry.area_id is None:
            room_events.append(self._changes.get(("room", device.id)))
            if isinstance(device, dr.ChildDeviceEntry) and not device.area_id:
                room_events.append(self._changes.get(("room", device.parent_device_id)))
        tag_events = [self._changes.get(("tags", entry.entity_id))]
        if previous and previous.entity_labels != direct:
            tag_events.extend(self._changes.get(("label", label_id)) for label_id in entry.labels)

        # Device names can contribute to the effective entity name. Ignore
        # unrelated edits when the entity doesn't inherit the changed part.
        name_events = [self._changes.get(("name", entry.entity_id))]
        if previous and name != previous.name:
            name_events.append(self._changes.get(("computed_name", entry.entity_id)))
            if device:
                name_events.append(self._changes.get(("computed_name", device.id)))
                if isinstance(device, dr.ChildDeviceEntry):
                    name_events.append(self._changes.get(("computed_name", device.parent_device_id)))
        members = _group_members(state.attributes) if state else None
        if members is None and (state is None or state.state in NO_STATE):
            known = self.groups.get(entry.id)
            members = None if known is None else tuple(known)
        classes = _device_classes(entry, state)
        return EntityInfo(
            entity_id=entry.entity_id,
            uid=entry.id,
            name=name,
            name_stamp=max((v for v in name_events if v), key=lambda v: v[0], default=name_stamp),
            area_id=area_id,
            area=area.name if area else "",
            device_id=entry.device_id,
            device_area_id=device_area if device_area in areas else None,
            labels=tuple(sorted(names)[:32]),
            entity_labels=direct,
            entity_only=entity_only,
            room=max((v for v in room_events if v), key=lambda v: v[0], default=room),
            tags=max((v for v in tag_events if v), key=lambda v: v[0], default=tags),
            device_class=_reported_class(entry, state, classes),
            device_classes=classes,
            members=members,
            ha_floor_id=area.floor_id if area else None,
            floor=floors[area.floor_id].name if area and area.floor_id and area.floor_id in floors else None,
        )

    @callback
    def _async_install(
        self,
        floors: Mapping[str, FloorInfo],
        areas: Mapping[str, AreaInfo],
        catalog: dict[str, EntityInfo],
        states: dict[str, State],
    ) -> None:
        moved = {e for e in catalog if e not in self.catalog or states.get(e) is not self._states.get(e)}
        self.catalog, self._states = catalog, states
        self.groups = {i.uid: list(i.members) for i in catalog.values() if i.members is not None}
        self._detector.async_track(
            [e for e, info in catalog.items() if is_logged(_domain(e), info.device_class)], states
        )
        with self._lock:
            self._dirty |= moved
        registry = Registry(
            self._next_revision, tuple(floors.values()), tuple(areas.values()),
            tuple(catalog.values()),
        )
        if self.registry.revision and registry.same_content(self.registry):
            return
        self._next_revision += 1
        self.registry = registry
        self._listener.async_registry_changed()

    def _warn_left_out(self, *left_out: int) -> None:
        if any(left_out) and left_out != self._left_out:
            _LOGGER.warning(
                "Home3D handles at most %s floors, %s areas and %s entities. Left out and not usable "
                "in the app: %s floors, %s areas, %s entities",
                MAX_FLOORS, MAX_AREAS, MAX_MIRRORED_ENTITIES, *left_out,
            )
        self._left_out = left_out

    # --- worker thread ------------------------------------------------------------

    def take_dirty(self) -> set[str]:
        with self._lock:
            dirty, self._dirty = self._dirty, set()
        return dirty

    def entity_ha_floor(self, entity_id: str) -> str | None:
        info = self.catalog.get(entity_id)
        return info.ha_floor_id if info else None

    def view(self, entity_id: str) -> EntityView | None:
        info, state = self.catalog.get(entity_id), self._states.get(entity_id)
        if info is None or state is None:
            return None
        classes = info.device_classes
        if device_class := state.attributes.get("device_class"):
            classes = classes | {str(device_class)}
        return EntityView(entity_id, state.state, state.attributes, classes)

    def row_json(self, entity_id: str, attrs: frozenset[str], limit: int | None = None) -> str | None:
        """The state with the allowed attributes, or None without a state. An integration can put
        anything in an attribute; if the row can't be sent as it is, it goes out without them."""
        if (state := self._states.get(entity_id)) is None:
            return None
        row = {"entity_id": entity_id, "state": state.state, "attributes": {},
               "ts": state.last_updated_timestamp}
        # Identification needs only transitions. In particular never export
        # titles, playback URLs or artwork, even under an overly broad policy.
        if _domain(entity_id) in STATE_ONLY_DOMAINS:
            return json_dumps(row)
        attributes = {
            key: value for key, value in state.attributes.items()
            if key in attrs and key not in DENIED_ATTRIBUTES
        }
        if _domain(entity_id) == "alarm_control_panel" and "code_source" in attrs:
            attributes["code_source"] = "plugin" if entity_id in self._alarm_code_entities else "user"
        try:
            text = json_dumps(row | {"attributes": attributes})
            if limit is None or len(text.encode()) <= limit:
                self._bad_rows.discard(entity_id)
                return text
            problem = "too big"
        except (TypeError, ValueError) as err:
            problem = str(err)
        if entity_id not in self._bad_rows:
            self._bad_rows.add(entity_id)
            _LOGGER.warning("Attributes of %s can't be sent: %s", entity_id, problem)
        return json_dumps(row)
