"""Run real HA editor and device adapters against isolated fixtures."""

from copy import deepcopy

import pytest
from homeassistant.helpers import device_registry as dr, entity_registry as er
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.home3d.automation_editor import async_choices, async_validate


@pytest.mark.parametrize("key", ["trigger", "triggers"])
async def test_validate_blocks(hass, key):
    config = {key: [{"platform": "event", "event_type": "fixture"},
                    {"trigger": "state", "entity_id": "light.fixture"}],
              "action": [{"service": "lock.unlock"}, {"action": "homeassistant.restart"}]}
    before = deepcopy(config)
    valid = await async_validate(hass, config)
    assert valid == {"issues": [], "sensitive": ["homeassistant.restart", "lock.unlock"]}
    assert config == before
    config[key][1]["entity_id"] = "invalid id"
    invalid = await async_validate(hass, config)
    assert invalid["issues"][0]["path"].startswith(f"{key}.1")
    assert invalid["issues"][0]["message"]


async def test_device_choices(hass):
    entry = MockConfigEntry(domain="light")
    entry.add_to_hass(hass)
    device = dr.async_get(hass).async_get_or_create(
        config_entry_id=entry.entry_id, identifiers={("light", "hall")}
    )
    entity = er.async_get(hass).async_get_or_create(
        "light", "test", "hall", suggested_object_id="hall", device_id=device.id
    )
    hass.states.async_set(entity.entity_id, "on")
    for args in [{"entity_id": entity.entity_id}, {"device_id": device.id}]:
        choices = await async_choices(hass, args)
        on = next(t for t in choices["triggers"] if t["config"].get("type") == "turned_on")
        assert on["config"]["device_id"] == device.id
        assert on["fields"][0]["name"] == "for"
        assert not (await async_validate(hass, {"triggers": [on["config"]], "actions": []}))["issues"]
