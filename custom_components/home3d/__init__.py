"""Home3D: connects this Home Assistant to one home in the Home3D app."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EVENT_HOMEASSISTANT_STOP, Platform
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryNotReady

from . import const
from .const import ADVERTISE_LAN, CONF_ADVERTISE
from .engine import Home3DEngine, storage_keys
from .storage import SnapshotFile

if TYPE_CHECKING:
    from .bonjour import Advertiser

PLATFORMS = [Platform.SWITCH]


@dataclass(slots=True)
class Home3DData:
    engine: Home3DEngine
    advertiser: Advertiser | None = None

    async def async_stop(self) -> None:
        if self.advertiser:
            await self.advertiser.async_stop()
        await self.engine.async_stop()


type Home3DConfigEntry = ConfigEntry[Home3DData]


async def async_setup_entry(hass: HomeAssistant, entry: Home3DConfigEntry) -> bool:
    engine = Home3DEngine(hass, entry)
    try:
        await engine.async_start()
    except OSError as err:
        raise ConfigEntryNotReady(f"LAN port unavailable: {err}") from err
    entry.runtime_data = data = Home3DData(engine)
    if const.ENABLE_LAN and engine.lan:
        from .bonjour import Advertiser  # imports zeroconf

        data.advertiser = Advertiser(hass, entry.data.get(CONF_ADVERTISE, ADVERTISE_LAN))
        await data.advertiser.async_start(engine.identity.link_id, engine.lan.port)
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    async def _async_shutdown(_event: object) -> None:
        await data.async_stop()

    entry.async_on_unload(
        hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, _async_shutdown)
    )
    return True


async def async_unload_entry(hass: HomeAssistant, entry: Home3DConfigEntry) -> bool:
    if not await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        return False
    await entry.runtime_data.async_stop()
    return True


async def async_remove_entry(hass: HomeAssistant, entry: Home3DConfigEntry) -> None:
    """The link key goes with the entry; so do the tokens, the policy and the pending events."""
    for key in storage_keys(entry.entry_id):
        await SnapshotFile.async_remove(hass, key)
