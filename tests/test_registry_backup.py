"""Backups use the live, unsaved registry contents and UTC retention."""

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from homeassistant.helpers import area_registry as ar

from custom_components.home3d.registry_backup import RegistryBackup


async def test_backup_before_first_write_and_daily(hass, start, monkeypatch):
    await start()
    backup = RegistryBackup(hass)
    root = Path(hass.config.path("home3d-backups"))
    assert not root.exists()
    ar.async_get(hass).async_create("Unflushed")
    await asyncio.gather(backup.async_ensure(), backup.async_ensure())
    [snapshot] = root.iterdir()
    assert {p.name for p in snapshot.iterdir()} == {
        f"core.{name}_registry" for name in ("entity", "device", "floor", "area", "label")
    }
    for path in snapshot.iterdir():
        data = json.loads(path.read_bytes())
        assert data["key"] == path.name and data["version"] and "minor_version" in data
    areas = json.loads((snapshot / "core.area_registry").read_bytes())["data"]["areas"]
    assert any(area["name"] == "Unflushed" for area in areas)

    await RegistryBackup(hass).async_ensure()
    assert len(list(root.iterdir())) == 2

    class Tomorrow(datetime):
        @classmethod
        def now(cls, tz):
            assert tz == UTC
            return datetime.now(tz) + timedelta(days=1)

    monkeypatch.setattr("custom_components.home3d.registry_backup.datetime", Tomorrow)
    await backup.async_ensure()
    assert len(list(root.iterdir())) == 3


async def test_rotation_and_backup_failure(hass, start):
    await start()
    backup = RegistryBackup(hass)
    root = Path(hass.config.path("home3d-backups"))
    root.mkdir(parents=True, exist_ok=True)
    for day in range(1, 32):
        (root / f"202001{day:02}T000000.000000Z").mkdir()
    extra = root / "other"
    extra.mkdir()
    await backup.async_ensure()
    assert extra.exists()
    assert len(list(root.iterdir())) == 31
    assert not (root / "20200102T000000.000000Z").exists()
    assert (root / "20200103T000000.000000Z").exists()
    root.rename(root.with_name("saved"))
    root.touch()
    backup = RegistryBackup(hass)
    with pytest.raises(OSError):
        await backup.async_ensure()
    root.unlink()
    await backup.async_ensure()
    assert len(list(root.iterdir())) == 1
