"""Local HA catalog. The tunnel boundary applies actor policy before serialization."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from homeassistant.core import HomeAssistant, State
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er

from .automation_adapters import Domain, async_blueprints, async_read_config, async_related


@dataclass(frozen=True, slots=True)
class CatalogItem:
    summary: dict[str, Any]
    config: dict[str, Any]
    trace_id: str | None
    private_inputs: frozenset[str] = frozenset()

    def projection(self, config: dict) -> dict:
        if not self.private_inputs:
            return config
        instance = config["use_blueprint"]
        values = {k: "[redacted]" if k in self.private_inputs else v for k, v in instance["input"].items()}
        return {**config, "use_blueprint": {**instance, "input": values}}


def _secret(value: Any) -> bool:
    # HA's annotated YAML loader retains the source of !secret strings.
    return str(getattr(value, "__config_file__", "")).rsplit("/", 1)[-1] == "secrets.yaml"


def _without_secrets(value: Any) -> Any:
    if _secret(value):
        return "[redacted]"
    if isinstance(value, dict):
        return {k: _without_secrets(v) for k, v in value.items() if not _secret(k)}
    if isinstance(value, list):
        return [_without_secrets(v) for v in value]
    return value


async def _editor_configs(hass: HomeAssistant, domain: Domain) -> dict[str, dict]:
    """Index only keys HA's EditKeyBased/EditIdBasedConfigView can address."""
    try:
        data = await async_read_config(hass, domain)
    except (HomeAssistantError, OSError):
        # A file using !secret, for example, is not readable by the config editor.
        return {}
    if domain == "script" and isinstance(data, dict):
        return {k: v for k, v in data.items() if isinstance(v, dict)}
    if not isinstance(data, list) or domain == "script":
        return {}
    return {
        row["id"]: row for row in data
        if isinstance(row, dict) and isinstance(row.get("id"), str) and row["id"]
    }


def _runtime_config(entity: Any, state: State) -> dict:
    """Use original blueprint inputs in preference to the substituted actions."""
    if (scene := getattr(entity, "scene_config", None)) is not None:
        return {
            **({"id": scene.id} if scene.id else {}),
            "name": scene.name,
            **({"icon": scene.icon} if scene.icon else {}),
            "entities": {
                ref: {"state": value.state, **value.attributes} for ref, value in scene.states.items()
            },
        }
    # Integration-provided scenes may have no HA YAML representation at all.
    return (
        getattr(entity, "raw_blueprint_inputs", None)
        or getattr(entity, "raw_config", None)
        or {"name": state.name}
    )


async def async_catalog(hass: HomeAssistant, domain: Domain) -> list[CatalogItem]:
    """Join HA's active entities to the fixed editor file, never by friendly name."""
    editor = await _editor_configs(hass, domain)
    registry = er.async_get(hass)
    component = hass.data.get(domain)
    platform = "homeassistant" if domain == "scene" else domain
    states = hass.states.async_all(domain)
    # Registry-disabled entities have no State. Keep their addressable configs
    # browsable, without adding phantom entities for abandoned file entries.
    for key, config in editor.items():
        ref = registry.async_get_entity_id(domain, platform, key)
        if ref and hass.states.get(ref) is None and (entry := registry.async_get(ref)) and entry.disabled:
            name = entry.name or entry.original_name or config.get("alias") or config.get("name")
            states.append(State(ref, "unavailable", {"friendly_name": name}))

    items = []
    catalog = None
    for state in states:
        ref = state.entity_id
        entity = component.get_entity(ref) if component else None
        entry = registry.async_get(ref)
        if entry is not None:
            key = entry.unique_id if entry.platform == platform else None
        elif entity is not None:
            key = entity.unique_id
        else:
            key = state.object_id if domain == "script" else state.attributes.get("id")
        if not isinstance(key, str):
            key = None

        editable = key in editor
        config = editor[key] if editable else _runtime_config(entity, state)
        source = "blueprint" if "use_blueprint" in config else "ui" if editable else "yaml"
        last = state.attributes.get("last_triggered")
        if isinstance(last, datetime):
            last = last.isoformat()
        enabled = None
        if domain == "automation" and state.state in ("on", "off"):
            enabled = state.state == "on"
        summary = {
            "id": f"{domain}_{hashlib.sha256(ref.encode()).hexdigest()}",
            "entity_id": ref,
            "name": _without_secrets(state.name),
            "enabled": enabled,
            "last_triggered": last,
            "mode": state.attributes.get("mode"),
            "source": source,
            "editable": editable,
        }
        private = frozenset()
        instance = config.get("use_blueprint")
        if isinstance(instance, dict) and isinstance(instance.get("input"), dict):
            from homeassistant.components.blueprint.models import Blueprint

            from .automation_blueprints import secret_inputs

            if catalog is None:
                catalog = await async_blueprints(hass, domain)
            blueprint = catalog.get(instance.get("path"))
            private = (
                secret_inputs(blueprint) if isinstance(blueprint, Blueprint) else frozenset(instance["input"])
            )
        trace_id = key if domain != "scene" else None
        items.append(CatalogItem(summary, _without_secrets(config), trace_id, private))
    return items


async def async_related_items(hass: HomeAssistant, entity_id: str) -> list[CatalogItem]:
    """The caller authorizes the pin. HA supplies its device, never the client."""
    results = [async_related(hass, "entity", entity_id)]
    entry = er.async_get(hass).async_get(entity_id)
    if entry is not None and entry.device_id:
        results.append(async_related(hass, "device", entry.device_id))
    items = []
    for domain in ("automation", "script", "scene"):
        refs = set().union(*(result.get(domain, ()) for result in results))
        if refs:
            items.extend(
                item for item in await async_catalog(hass, domain) if item.summary["entity_id"] in refs
            )
    return items
