"""Home Assistant internals used by the automation bridge.

The adapters return raw HA data
for local processing. Never forward these values without member masking.
"""

from __future__ import annotations

from pkgutil import resolve_name
from typing import Any, Literal

from homeassistant import config, const
from homeassistant.core import HomeAssistant

type Domain = Literal["automation", "script", "scene"]
type Block = Literal["triggers", "conditions", "actions"]

# Static import targets only. Lazy loading keeps a changed HA internal from
# breaking the rest of the integration at startup.
_HELPERS = {
    "config": (
        "components.config.view:_read",
        "components.config.view:_write",
        "components.config.automation:EditAutomationConfigView._write_value",
        "components.automation.config:async_validate_config_item",
        "components.config.script:EditScriptConfigView._write_value",
        "components.config.scene:EditSceneConfigView._write_value",
        "components.script.config:async_validate_config_item",
        "components.homeassistant.scene:PLATFORM_SCHEMA",
    ),
    "trace": ("components.trace.util:async_get_trace", "components.trace.util:async_list_traces"),
    "search": ("components.search:Searcher.async_search", "helpers.entity:entity_sources"),
    "device_automation": (
        "components.device_automation:async_get_device_automations",
        "components.device_automation:DeviceAutomationType",
        "components.device_automation:_async_get_device_automation_capabilities",
        "components.websocket_api.automation:async_get_triggers_for_target",
        "components.websocket_api.automation:async_get_conditions_for_target",
        "components.websocket_api.automation:async_get_services_for_target",
        "helpers.trigger:async_get_all_descriptions",
        "helpers.condition:async_get_all_descriptions",
        "helpers.service:async_get_all_descriptions",
    ),
    "blueprint": (
        "components.automation.helpers:async_get_blueprints",
        "components.automation.config:AUTOMATION_BLUEPRINT_SCHEMA",
        "components.blueprint.models:DomainBlueprints.async_get_blueprints",
        "components.blueprint.models:DomainBlueprints.async_add_blueprint",
        "components.blueprint.models:BlueprintInputs.async_substitute",
    ),
    "validation": (
        ("helpers.script:async_validate_block_collect_errors",)
        if const.MINOR_VERSION == 12
        else (
            "helpers.config_validation:TRIGGER_SCHEMA",
            "helpers.config_validation:CONDITIONS_SCHEMA",
            "helpers.config_validation:SCRIPT_SCHEMA",
            "helpers.trigger:async_validate_trigger_config",
            "helpers.condition:async_validate_conditions_config",
            "helpers.script:async_validate_actions_config",
        )
    ),
}


def _available(names: tuple[str, ...]) -> bool:
    try:
        return all(callable(resolve_name(f"homeassistant.{name}")) for name in names)
    except ImportError, AttributeError:
        return False


def capabilities(hass: HomeAssistant) -> dict[str, Any]:
    """Run in HA's executor. Check the API surface without accessing live state."""
    tested = const.__short_version__ in {"2026.11", "2026.12"}
    helpers = {key: tested and _available(names) for key, names in _HELPERS.items()}
    return {"version": const.__version__, "supported": all(helpers.values()), "helpers": helpers}


async def async_read_config(hass: HomeAssistant, domain: Domain) -> Any:
    """Use the editor's YAML loader on the three editor-owned paths only."""
    from homeassistant.components.config.view import _read

    path = {
        "automation": config.AUTOMATION_CONFIG_PATH,
        "script": config.SCRIPT_CONFIG_PATH,
        "scene": config.SCENE_CONFIG_PATH,
    }[domain]
    return await hass.async_add_executor_job(_read, hass.config.path(path))


async def async_trace(
    hass: HomeAssistant, domain: Literal["automation", "script"], item_id: str, run_id: str | None = None
) -> list[dict[str, Any]] | dict[str, Any]:
    from homeassistant.components.trace.util import async_get_trace, async_list_traces

    key = f"{domain}.{item_id}"
    if run_id is None:
        return await async_list_traces(hass, domain, key)
    return await async_get_trace(hass, key, run_id)


def async_related(
    hass: HomeAssistant, kind: Literal["device", "entity"], item_id: str
) -> dict[str, set[str]]:
    from homeassistant.components.search import ItemType, Searcher
    from homeassistant.helpers.entity import entity_sources

    item_type = {"device": ItemType.DEVICE, "entity": ItemType.ENTITY}[kind]
    return Searcher(hass, entity_sources(hass)).async_search(item_type, item_id)


async def async_device_automations(
    hass: HomeAssistant, kind: Literal["trigger", "condition", "action"], device_id: str
) -> list[dict[str, Any]]:
    from homeassistant.components.device_automation import DeviceAutomationType, async_get_device_automations

    rows = await async_get_device_automations(hass, DeviceAutomationType[kind.upper()], [device_id])
    return rows[device_id]


async def async_blueprints(hass: HomeAssistant, domain: Literal["automation", "script"]) -> dict[str, Any]:
    from homeassistant.components.blueprint.const import DOMAIN

    store = hass.data.get(DOMAIN, {}).get(domain)
    return {} if store is None else await store.async_get_blueprints()


async def async_validate_block(hass: HomeAssistant, kind: Block, block: list[Any]) -> None:
    """Mirror validate_config. Preserve HA's validation exceptions for the caller."""
    from homeassistant.helpers import config_validation as cv, script

    if const.MINOR_VERSION == 12:
        await script.async_validate_block_collect_errors(hass, kind, block)
        return

    from homeassistant.helpers.condition import async_validate_conditions_config
    from homeassistant.helpers.trigger import async_validate_trigger_config

    schema, validate = {
        "triggers": (cv.TRIGGER_SCHEMA, async_validate_trigger_config),
        "conditions": (cv.CONDITIONS_SCHEMA, async_validate_conditions_config),
        "actions": (cv.SCRIPT_SCHEMA, script.async_validate_actions_config),
    }[kind]
    await validate(hass, schema(block))
