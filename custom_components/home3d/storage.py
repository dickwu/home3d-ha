"""One ordered, durable save path per file.

Home Assistant's ``Store`` logs a failed write and carries on, and callers hand it finished data. Here
the data is built when the write starts, writes never overlap, and a failed write raises. So an older
snapshot can't overwrite a newer one, and "saved" means "on disk".
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from collections.abc import Awaitable, Callable
from typing import Any

from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.json import save_json
from homeassistant.helpers.storage import STORAGE_DIR
from homeassistant.util.json import load_json

_LOGGER = logging.getLogger(__name__)
STORAGE_VERSION = 1


class SnapshotFile:
    """Lives on Home Assistant's event loop."""

    def __init__(
        self, hass: HomeAssistant, key: str, build: Callable[[], Awaitable[dict[str, Any]]]
    ) -> None:
        self._hass = hass
        self._key = key
        self._build = build
        self._lock = asyncio.Lock()
        self._timer: asyncio.TimerHandle | None = None
        self._queued = False

    @property
    def path(self) -> str:
        return self._hass.config.path(STORAGE_DIR, self._key)

    async def async_load(self) -> dict[str, Any] | None:
        """{} if there is no file yet, None if it can't be read."""
        try:
            content = await self._hass.async_add_executor_job(load_json, self.path)
            return content["data"] if content else {}  # type: ignore[index,call-overload]
        except (HomeAssistantError, KeyError, TypeError):
            _LOGGER.error("Home3D can't read %s", self.path)
            return None

    @callback
    def async_schedule(self, delay: float) -> None:
        """Save within ``delay`` seconds. Later calls never postpone an earlier one."""
        if self._queued:
            return  # that save has not built its data yet, so it includes this change
        when = self._hass.loop.time() + delay
        if self._timer is not None:
            if self._timer.when() <= when:
                return
            self._timer.cancel()
        self._timer = self._hass.loop.call_at(when, self._async_timer)

    @callback
    def _async_timer(self) -> None:
        self._timer = None
        self._queued = True
        self._hass.async_create_task(self.async_save_logged(), f"save {self._key}")

    async def async_save_logged(self) -> None:
        try:
            await self.async_save()
        except HomeAssistantError as err:
            _LOGGER.error("Home3D could not save %s: %s", self._key, err)
        finally:
            self._queued = False

    async def async_save(self) -> None:
        """Returns once everything up to this call is on disk. Raises if it is not."""
        async with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            self._queued = False
            data = await self._build()
            await self._hass.async_add_executor_job(self._write, data)

    def _write(self, data: dict[str, Any]) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        content = {"version": STORAGE_VERSION, "minor_version": 1, "key": self._key, "data": data}
        save_json(self.path, content, private=True, atomic_writes=True)  # fsync, then rename

    @staticmethod
    async def async_remove(hass: HomeAssistant, key: str) -> None:
        """Only after the owner of the file has stopped."""

        def remove() -> None:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(hass.config.path(STORAGE_DIR, key))

        await hass.async_add_executor_job(remove)
