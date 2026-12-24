"""Advertise _home3d._tcp. The TXT record holds the protocol version and an opaque id, nothing else."""

from __future__ import annotations

import hashlib
import logging

from homeassistant.core import HomeAssistant
from zeroconf.asyncio import AsyncServiceInfo, AsyncZeroconf

from .const import ADVERTISE_LAN, PROTOCOL_VERSION, SERVICE_TYPE

_LOGGER = logging.getLogger(__name__)


def opaque_id(link_id: str) -> str:
    return hashlib.sha256(b"home3d.bonjour.v1" + link_id.encode()).hexdigest()[:16]


def service_info(link_id: str, port: int, addresses: list[bytes]) -> AsyncServiceInfo:
    name = f"Home3D-{opaque_id(link_id)[:8]}"
    return AsyncServiceInfo(
        SERVICE_TYPE,
        f"{name}.{SERVICE_TYPE}",
        port=port,
        addresses=addresses,
        server=f"{name.lower()}.local.",
        properties={"v": PROTOCOL_VERSION, "id": opaque_id(link_id)},
    )


class Advertiser:
    def __init__(self, hass: HomeAssistant, mode: str) -> None:
        self._hass = hass
        self._mode = mode
        self._zeroconf: AsyncZeroconf | None = None
        self._info: AsyncServiceInfo | None = None

    async def async_start(self, link_id: str, port: int) -> None:
        """Best effort: without Bonjour the App still tries the last known address."""
        if self._mode != ADVERTISE_LAN:
            return
        if "zeroconf" not in self._hass.config.components:
            _LOGGER.warning("HA's zeroconf integration is not loaded: not advertising Home3D")
            return
        from homeassistant.components import network, zeroconf

        # Always HA's shared instance: HA hands that one out even to code that creates its own.
        shared = await zeroconf.async_get_async_instance(self._hass)
        addresses = [
            ip.packed for ip in await network.async_get_enabled_source_ips(self._hass)
            if ip.version == 4 and not ip.is_loopback
        ]
        info = service_info(link_id, port, addresses)
        try:
            await shared.async_register_service(info, allow_name_change=True)
        except Exception:
            _LOGGER.warning("Could not advertise Home3D on the local network", exc_info=True)
            return
        self._zeroconf, self._info = shared, info

    async def async_stop(self) -> None:
        if self._zeroconf is None or self._info is None:
            return
        await self._zeroconf.async_unregister_service(self._info)
        self._zeroconf = self._info = None
