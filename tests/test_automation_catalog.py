"""Exercise the installed HA entity components and native related-item search."""

import json
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path

from homeassistant.helpers import device_registry as dr, entity_registry as er
from homeassistant.setup import async_setup_component
from homeassistant.util.yaml import Secrets, load_yaml
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.home3d.automation_catalog import async_catalog, async_related_items


async def test_automation_ui_and_yaml(hass, tmp_path):
    hass.config.config_dir = str(tmp_path)
    actions = [{"action": "light.turn_on", "target": {"entity_id": "light.entry"}}]
    ui = {"id": "1234", "alias": "Evening", "triggers": [], "actions": actions}
    package = ui | {"id": "packaged", "alias": "Package"}
    no_id = {"alias": "No ID", "trigger": [], "action": actions}
    (tmp_path / "automations.yaml").write_text(json.dumps([ui, no_id]))
    assert await async_setup_component(hass, "automation", {"automation": deepcopy([ui, package, no_id])})
    await hass.async_block_till_done()
    items = {i.summary["name"]: i for i in await async_catalog(hass, "automation")}
    assert items["Evening"].summary["source"] == "ui"
    assert items["Evening"].summary["editable"]
    assert items["Evening"].trace_id == "1234"
    assert items["Package"].trace_id == "packaged"
    assert items["No ID"].trace_id is None
    for name, config in (("No ID", no_id), ("Package", package)):
        assert items[name].summary["source"] == "yaml"
        assert not items[name].summary["editable"]
        assert items[name].config == config
    assert len({i.summary["id"] for i in items.values()}) == 3


async def test_scripts_scenes_and_related_device(hass, tmp_path):
    hass.config.config_dir = str(tmp_path)
    config_entry = MockConfigEntry(domain="test")
    config_entry.add_to_hass(hass)
    device = dr.async_get(hass).async_get_or_create(
        config_entry_id=config_entry.entry_id, identifiers={("test", "hall")}
    )
    for name in ("entry", "sibling"):
        er.async_get(hass).async_get_or_create(
            "light", "test", name, suggested_object_id=name, device_id=device.id
        )
    script = {"alias": "Hall", "sequence": [{"action": "light.turn_on", "target": {"device_id": device.id}}]}
    scene = {"id": "123", "name": "Night", "entities": {"light.sibling": {"state": "off"}}}
    other = {"name": "Unrelated", "entities": {"light.elsewhere": "on"}}
    direct = {"name": "Direct", "entities": {"light.entry": "off"}}
    (tmp_path / "scripts.yaml").write_text(json.dumps({"hall": script}))
    (tmp_path / "scenes.yaml").write_text(json.dumps([scene]))
    assert await async_setup_component(hass, "script", {"script": {"hall": script}})
    assert await async_setup_component(hass, "scene", {"scene": [scene, other, direct]})
    await hass.async_block_till_done()
    items = await async_related_items(hass, "light.entry")
    assert sorted(i.summary["name"] for i in items) == ["Direct", "Hall", "Night"]
    direct_item, script_item, scene_item = sorted(items, key=lambda i: i.summary["name"])
    assert script_item.trace_id == "hall"
    assert script_item.config == script
    assert script_item.summary["enabled"] is None
    assert script_item.summary["editable"]
    assert scene_item.summary["editable"]
    assert scene_item.config == scene
    assert scene_item.trace_id is None
    assert not direct_item.summary["editable"]
    assert direct_item.config["entities"]["light.entry"] == {"state": "off"}


async def test_blueprint_and_last_triggered(hass, tmp_path):
    hass.config.config_dir = str(tmp_path)
    config = {"id": "ha-id", "use_blueprint": {"path": "demo/on.yaml", "input": {"x": 1}}}
    (tmp_path / "automations.yaml").write_text(json.dumps([config]))
    last = datetime(2026, 1, 2, tzinfo=UTC)
    hass.states.async_set("automation.renamed", "off", {"id": "ha-id", "last_triggered": last})
    item, = await async_catalog(hass, "automation")
    assert item.config == config
    assert item.summary["source"] == "blueprint"
    assert item.summary["editable"]
    assert item.summary["enabled"] is False
    assert item.summary["last_triggered"] == last.isoformat()


async def test_annotated_yaml_secrets(hass, tmp_path):
    hass.config.config_dir = str(tmp_path)
    (tmp_path / "secrets.yaml").write_text('pin: "fixture-secret"\n')
    path = tmp_path / "scripts.yaml"
    path.write_text(
        "night:\n  sequence:\n    - action: notify.send\n      data:\n        message: !secret pin\n"
    )
    scripts = await hass.async_add_executor_job(load_yaml, path, Secrets(Path(tmp_path)))
    assert await async_setup_component(hass, "script", {"script": scripts})
    await hass.async_block_till_done()
    item, = await async_catalog(hass, "script")
    assert not item.summary["editable"]
    assert item.config["sequence"][0]["data"]["message"] == "[redacted]"


async def test_disabled_registry_item_stays_browsable(hass, tmp_path):
    hass.config.config_dir = str(tmp_path)
    er.async_get(hass).async_get_or_create(
        "script", "script", "hall", suggested_object_id="renamed", disabled_by=er.RegistryEntryDisabler.USER
    )
    script = {"alias": "Hall", "sequence": []}
    (tmp_path / "scripts.yaml").write_text(json.dumps({"hall": script, "orphan": {}}))
    item, = await async_catalog(hass, "script")
    assert item.summary["entity_id"] == "script.renamed"
    assert item.summary["name"] == "Hall"
    assert item.config == script
    assert item.trace_id == "hall"
    assert hass.states.get("script.renamed") is None
