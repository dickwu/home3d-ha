"""HA event-loop adapters for the automation editor. No transport or policy here."""

from __future__ import annotations

import json
from copy import deepcopy
from typing import Any

import probatio
from homeassistant import const
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er

from .automation_adapters import Block, Domain, async_device_automations, async_validate_block
from .automation_helpers import mask_result, sensitive_actions
from .signing import SignatureError

MAX_CONFIG = 256 * 1024
MAX_DEPTH = 20


def check_depth(value: Any, depth: int = 1) -> None:
    if isinstance(value, (dict, list)):
        if depth > MAX_DEPTH:
            raise SignatureError("bad_request")
        for child in value.values() if isinstance(value, dict) else value:
            check_depth(child, depth + 1)


def check_config(config: Any) -> None:
    if not isinstance(config, dict):
        raise SignatureError("bad_request")
    check_depth(config)
    try:
        raw = json.dumps(config, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        if len(raw.encode()) > MAX_CONFIG:
            raise SignatureError("bad_request")
    except ValueError as err:
        raise SignatureError("bad_request") from err


def _issue(path, message: str) -> dict[str, str]:
    return {"path": ".".join(map(str, path)), "message": message[:512]}


def block_slots(block: dict):
    """Walk only HA block slots, never user variables, service data or event payloads."""
    for key in ("conditions", "and", "or", "not", "if", "while", "until"):
        if key in block:
            yield "conditions", [key], block[key]
    for key in ("sequence", "then", "else", "default", "parallel"):
        if key in block:
            yield "actions", [key], block[key]
    if "wait_for_trigger" in block:
        yield "triggers", ["wait_for_trigger"], block["wait_for_trigger"]
    if isinstance(repeat := block.get("repeat"), dict):
        for kind, path, children in block_slots(repeat):
            yield kind, ["repeat", *path], children
    cases = block.get("choose", [])
    for index, case in enumerate(cases if isinstance(cases, list) else [cases]):
        if isinstance(case, dict):
            for kind, path, children in block_slots(case):
                yield kind, ["choose", index, *path], children


async def _locate_errors(hass: HomeAssistant, kind: Block, blocks, prefix: list, issues: list) -> None:
    """2026.11 platform validators can lose the entire path. Isolate only failing branches."""
    for index, block in enumerate(blocks if isinstance(blocks, list) else [blocks]):
        if len(issues) >= 100:
            return
        try:
            await async_validate_block(hass, kind, [deepcopy(block)])
        except (probatio.Invalid, HomeAssistantError) as err:
            path = list(getattr(err, "path", []))
            location = [*prefix, index]
            if path[:1] == [0]:
                path = path[1:]
            elif isinstance(block, dict) and kind != "triggers":
                before = len(issues)
                for child_kind, slot, children in block_slots(block):
                    await _locate_errors(hass, child_kind, children, [*location, *slot], issues)
                if len(issues) > before:
                    continue
            issues.append(_issue([*location, *path], getattr(err, "msg", str(err))))


def validate_scene(config: dict) -> dict:
    """Use just the built-in scene schema, never a caller-selected platform."""
    from homeassistant.components.homeassistant.scene import PLATFORM_SCHEMA

    return PLATFORM_SCHEMA({"platform": "homeassistant", "states": [deepcopy(config)]})["states"][0]


def _scene_issues(config: dict, err: Exception) -> list[dict]:
    from homeassistant.components.homeassistant.scene import STATES_SCHEMA

    # The built-in converter reports only the enclosing entities dictionary.
    path = list(getattr(err, "path", []))
    if path[:2] == ["states", 0]:
        path = path[2:]
    if path == ["entities"] and isinstance(entities := config.get("entities"), dict):
        for ref, state in entities.items():
            try:
                STATES_SCHEMA({ref: state})
            except (probatio.Invalid, HomeAssistantError):
                path.append(ref)
                break
    return [_issue(path, getattr(err, "msg", str(err)))]


async def async_preview(hass: HomeAssistant, config: dict) -> dict:
    from .automation_blueprints import async_substitute

    try:
        expanded = await async_substitute(hass, config)
        if "use_blueprint" in expanded:
            raise SignatureError("validation_failed")
    except (probatio.Invalid, HomeAssistantError, SignatureError, ValueError, TypeError) as err:
        missing = getattr(err, "missing", None)
        paths = [["use_blueprint", "input", name] for name in sorted(missing)] if missing else []
        return {
            "message": "validation_failed",
            "issues": [_issue(path, "Invalid blueprint input") for path in paths or [["use_blueprint"]]],
        }
    validation = await async_validate(hass, expanded)
    if validation["issues"]:
        return {"message": "validation_failed", "issues": validation["issues"]}
    return {"config": mask_result(expanded, None), "sensitive": validation["sensitive"]}


async def async_validate(hass: HomeAssistant, config: dict, domain: Domain = "automation") -> dict:
    """Use the editor's complete validator; never write HA's normalized return value."""
    from homeassistant.components.automation.config import async_validate_config_item
    from homeassistant.components.script.config import async_validate_config_item as validate_script

    issues = []
    if "use_blueprint" in config:
        if domain != "automation":
            raise SignatureError("read_only_yaml")
        preview = await async_preview(hass, config)
        return {
            "issues": preview.get("issues", []),
            "sensitive": sorted(set(preview.get("sensitive", [])) | {"use_blueprint"}),
        }
    try:
        if domain == "automation":
            await async_validate_config_item(hass, config.get("id", ""), deepcopy(config))
        elif domain == "script":
            # The mapping key is assigned by HA, outside the submitted config.
            await validate_script(hass, "home3d_script", deepcopy(config))
        elif domain == "scene":
            validate_scene(config)
        else:
            raise SignatureError("bad_request")
    except (probatio.Invalid, HomeAssistantError) as err:
        if domain == "scene":
            issues = _scene_issues(config, err)
        elif const.MINOR_VERSION == 12:
            from homeassistant.helpers.validation_errors import validation_errors_as_dicts

            issues = [_issue(e["path"], e["message"]) for e in validation_errors_as_dicts(err)]
        else:
            if domain == "script":
                await _locate_errors(hass, "actions", config.get("sequence", []), ["sequence"], issues)
            else:
                for kind in ("triggers", "conditions", "actions"):
                    key = kind[:-1] if kind[:-1] in config else kind
                    await _locate_errors(hass, kind, config.get(key, []), [key], issues)
            if not issues:
                path = list(getattr(err, "path", []))
                if path and path[0] in ("actions", "triggers", "conditions") and path[0][:-1] in config:
                    path[0] = path[0][:-1]
                issues = [_issue(path, getattr(err, "msg", str(err)))]
    # Some platform validators interpolate submitted values in messages.
    if mask_result(config, None) != config:
        for issue in issues:
            issue["message"] = "Invalid configuration"
    return {"issues": issues[:100], "sensitive": sensitive_actions(config)}


def _fields(fields: list[dict]) -> list[dict]:
    result = []
    for field in fields:
        item: dict[str, Any] = {"name": field["name"], "required": bool(field.get("required"))}
        if isinstance(field.get("selector"), dict):
            item["selector"] = field["selector"]
        elif field.get("type") in {"integer", "float", "boolean", "string", "positive_time_period_dict"}:
            kind = {"integer": "number", "float": "number", "string": "text",
                    "positive_time_period_dict": "duration"}.get(field["type"], field["type"])
            item["selector"] = {kind: {}}
        result.append(item)
    return result


async def async_choices(hass: HomeAssistant, args: dict[str, str]) -> dict:
    """Resolve pins locally. Return insertable device blocks and target-specific suggestions."""
    from homeassistant.components.device_automation import (
        DeviceAutomationType,
        _async_get_device_automation_capabilities,
    )
    from homeassistant.components.device_automation.exceptions import DeviceNotFound
    from homeassistant.components.websocket_api import automation
    from homeassistant.helpers import condition, service, trigger

    device_id = args.get("device_id")
    if ref := args.get("entity_id"):
        entry = er.async_get(hass).async_get(ref)
        if entry is None and hass.states.get(ref) is None:
            raise SignatureError("not_found")
        device_id = entry.device_id if entry else None

    choices = {"triggers": [], "conditions": [], "actions": []}
    target = {key: [value] for key, value in args.items()}
    for kind, suggest, descriptions in (
        ("trigger", automation.async_get_triggers_for_target, trigger.async_get_all_descriptions),
        ("condition", automation.async_get_conditions_for_target, condition.async_get_all_descriptions),
        ("action", automation.async_get_services_for_target, service.async_get_all_descriptions),
    ):
        rows = choices[kind + "s"]
        if device_id:
            try:
                blocks = await async_device_automations(hass, kind, device_id)
            except DeviceNotFound as err:
                raise SignatureError("not_found") from err
            for block in blocks:
                capabilities = await _async_get_device_automation_capabilities(
                    hass, DeviceAutomationType[kind.upper()], block
                )
                config = {k: v for k, v in block.items() if k != "metadata"}
                rows.append({"config": config, "fields": _fields(capabilities.get("extra_fields", []))})

        try:
            suggestions = await suggest(hass, target, True)
            catalog = await descriptions(hass)
        except ModuleNotFoundError:
            # HA service descriptions load feature enums for unrelated optional integrations.
            # Keep the device actions and other choices if that catalog cannot be loaded.
            if kind != "action":
                raise
            continue
        for name in sorted(suggestions):
            if kind == "action":
                domain, _, key = name.partition(".")
                description = catalog.get(domain, {}).get(key)
            else:
                description = catalog.get(name)
            fields = [{"name": key, **value} for key, value in (description or {}).get("fields", {}).items()]
            config = {kind: name, "target": target}
            if kind != "action":
                config["options"] = {f["name"]: f["default"] for f in fields if "default" in f}
            rows.append({"config": config, "fields": _fields(fields)})
    return mask_result(choices, None)
