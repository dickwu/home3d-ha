"""The HA admin's kill switch for remote access."""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from . import Home3DConfigEntry
from .engine import Home3DEngine


async def async_setup_entry(
    hass: HomeAssistant,
    entry: Home3DConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    async_add_entities([RemoteAccessSwitch(entry.runtime_data.engine)])


class RemoteAccessSwitch(SwitchEntity):
    """Off: no states, events, history or commands over the tunnel; only the registry and the policy."""

    _attr_has_entity_name = True
    _attr_translation_key = "remote_access"
    _attr_entity_category = EntityCategory.CONFIG
    _attr_should_poll = False

    def __init__(self, engine: Home3DEngine) -> None:
        self._engine = engine
        self._attr_unique_id = f"{engine.identity.link_id}_remote_access"

    @property
    def is_on(self) -> bool:
        return self._engine.remote_access

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self._engine.async_set_remote_access(True)
        self.async_write_ha_state()

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self._engine.async_set_remote_access(False)
        self.async_write_ha_state()
