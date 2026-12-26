"""Capture HA's five live registries before changing grouping, including deferred saves."""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import tempfile
from datetime import UTC, date, datetime
from pathlib import Path

from homeassistant.core import HomeAssistant
from homeassistant.helpers import (
    area_registry,
    device_registry,
    entity_registry,
    floor_registry,
    label_registry,
)
from homeassistant.helpers.json import json_bytes

_REGISTRIES = (device_registry, entity_registry, area_registry, floor_registry, label_registry)
_TIMESTAMP = re.compile(r"[0-9]{8}T[0-9]{6}\.[0-9]{6}Z")


def _save(root: Path, stamp: str, files: dict[str, bytes]) -> None:
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.is_symlink():
        raise OSError("Unexpected backup symlink")
    stage = Path(tempfile.mkdtemp(dir=root))
    try:
        for key, data in files.items():
            with (stage / key).open("xb") as output:
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
        stage.rename(root / stamp)
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise

    backups = sorted(
        path for path in root.iterdir()
        if _TIMESTAMP.fullmatch(path.name) and not path.is_symlink() and path.is_dir()
    )
    for old in backups[:-30]:
        shutil.rmtree(old)


class RegistryBackup:
    """A new instance per integration session. Failure always blocks the mutation."""

    def __init__(self, hass: HomeAssistant) -> None:
        self._hass = hass
        self._day: date | None = None
        self._lock = asyncio.Lock()

    async def async_ensure(self) -> None:
        async with self._lock:
            now = datetime.now(UTC)
            if self._day == now.date():
                return
            # HA can delay storage writes for minutes, and an empty registry has
            # no file yet. Capture the same versioned payload HA would save.
            # Fail closed if a future HA changes this read-only serializer.
            files = {
                module.STORAGE_KEY: json_bytes({
                    "version": module.STORAGE_VERSION_MAJOR,
                    "minor_version": module.STORAGE_VERSION_MINOR,
                    "key": module.STORAGE_KEY,
                    "data": module.async_get(self._hass)._data_to_save(),
                })
                for module in _REGISTRIES
            }
            await self._hass.async_add_executor_job(
                _save, Path(self._hass.config.path("home3d-backups")),
                now.strftime("%Y%m%dT%H%M%S.%fZ"), files,
            )
            self._day = now.date()
