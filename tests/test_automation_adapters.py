"""Compatibility checks against installed HA internals, without a live instance."""

from unittest.mock import AsyncMock, Mock

import probatio
import pytest
from homeassistant import const
from homeassistant.components.blueprint.const import DOMAIN as BLUEPRINT
from homeassistant.components.device_automation.exceptions import DeviceNotFound
from homeassistant.components.trace import util
from homeassistant.components.trace.const import DATA_TRACE, DATA_TRACES_RESTORED
from homeassistant.components.trace.models import TraceBuckets
from homeassistant.exceptions import HomeAssistantError

from custom_components.home3d import automation_adapters as adapters


async def test_capabilities(hass, monkeypatch):
    result = await hass.async_add_executor_job(adapters.capabilities, hass)
    assert result["version"] == const.__version__
    assert result["supported"]
    assert result["helpers"] == dict.fromkeys(
        ["config", "trace", "search", "device_automation", "blueprint", "validation"], True
    )
    monkeypatch.delattr(util, "async_get_trace")
    result = await hass.async_add_executor_job(adapters.capabilities, hass)
    assert not result["supported"] and not result["helpers"]["trace"]
    assert result["helpers"]["config"]
    monkeypatch.setattr(const, "__short_version__", "2026.10")
    result = await hass.async_add_executor_job(adapters.capabilities, hass)
    assert not result["supported"] and not any(result["helpers"].values())


async def test_fixed_editor_paths(hass, tmp_path):
    hass.config.config_dir = str(tmp_path)
    for domain in ("automation", "script", "scene"):
        (tmp_path / f"{domain}s.yaml").write_text(f"alias: {domain}\n")
        assert await adapters.async_read_config(hass, domain) == {"alias": domain}
    with pytest.raises(KeyError):
        await adapters.async_read_config(hass, "../secrets.yaml")


async def test_trace_store(hass):
    trace = Mock()
    trace.as_short_dict.return_value = {"run_id": "r"}
    trace.as_extended_dict.return_value = {"run_id": "r", "trace": {}}
    hass.data[DATA_TRACES_RESTORED] = True
    hass.data[DATA_TRACE] = {"script.test": TraceBuckets(runs={"r": trace}, not_triggered={})}
    assert await adapters.async_trace(hass, "script", "test") == [{"run_id": "r"}]
    assert await adapters.async_trace(hass, "script", "test", "r") == {"run_id": "r", "trace": {}}
    with pytest.raises(KeyError):
        await adapters.async_trace(hass, "automation", "test", "r")


async def test_search_and_device_helpers(hass):
    assert adapters.async_related(hass, "entity", "light.missing") == {}
    assert adapters.async_related(hass, "device", "missing") == {}
    for kind in ("trigger", "condition", "action"):
        with pytest.raises(DeviceNotFound):
            await adapters.async_device_automations(hass, kind, "missing")


async def test_registered_blueprint_store(hass):
    store = AsyncMock()
    store.async_get_blueprints.return_value = {"fixture.yaml": None}
    hass.data[BLUEPRINT] = {"automation": store}
    assert await adapters.async_blueprints(hass, "automation") == {"fixture.yaml": None}
    assert await adapters.async_blueprints(hass, "script") == {}
    store.async_get_blueprints.assert_awaited_once_with()


@pytest.mark.parametrize("kind", ["triggers", "conditions", "actions"])
async def test_native_validation(hass, kind):
    await adapters.async_validate_block(hass, kind, [])
    with pytest.raises((probatio.Invalid, HomeAssistantError)):
        await adapters.async_validate_block(hass, kind, [{"bogus": True}])
