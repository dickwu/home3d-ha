"""Exercise the built-in script and scene editors against isolated HA instances."""

from copy import deepcopy

import pytest

from custom_components.home3d.automation_editor import async_validate
from custom_components.home3d.signing import SignatureError

SCRIPT = {
    "alias": "Evening",
    "fields": {
        "shade": {"name": "Colour", "default": "blue", "required": True, "selector": {"text": {}}},
    },
    "mode": "queued",
    "max": 3,
    "sequence": [{"if": [{"condition": "template", "value_template": "{{ true }}"}],
                  "then": [{"service": "light.turn_on", "data": {"color_name": "{{ shade }}"}}]}],
}
SCENE = {
    "name": "Evening",
    "entities": {"light.entry": {"state": "on", "brightness": 128, "rgb_color": [12, 34, 56]},
                 "light.hall": False, "light.porch": "off"},
    "metadata": {"light.hall": {"entity_only": True}},
}


@pytest.mark.parametrize(("domain", "config"), [("script", SCRIPT), ("scene", SCENE)])
async def test_validate_without_normalizing(hass, domain, config):
    before = deepcopy(config)
    assert (await async_validate(hass, config, domain))["issues"] == []
    assert config == before
    with pytest.raises(SignatureError, match="read_only_yaml"):
        await async_validate(hass, {"use_blueprint": {}}, domain)


@pytest.mark.parametrize(("domain", "config", "prefix"), [
    ("script", SCRIPT | {"mode": "unsupported"}, "mode"),
    ("script", SCRIPT | {"fields": {"test": {"selector": {"unknown": {}}}}}, "fields.test"),
    ("script", SCRIPT | {"sequence": [{"delay": 1}, {"action": "invalid action"}]}, "sequence.1"),
    ("scene", SCENE | {"entities": {"light.hall": {"brightness": 10}}}, "entities.light.hall"),
    ("scene", SCENE | {"entities": {"invalid id": "off"}}, "entities.invalid id"),
    ("scene", SCENE | {"platform": "external"}, "platform"),
])
async def test_locate_validation_failure(hass, domain, config, prefix):
    result = await async_validate(hass, config, domain)
    assert any(issue["path"].startswith(prefix) for issue in result["issues"]), result
