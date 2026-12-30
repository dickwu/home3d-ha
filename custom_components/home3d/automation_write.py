"""Guarded HA-loop automation edits. Never accept a file path or service name."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from collections.abc import Awaitable, Callable, Iterator
from copy import deepcopy
from pathlib import Path
from typing import Any

from homeassistant import config as ha_config
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.json import json_dumps
from homeassistant.util.file import write_utf8_file_atomic

from .automation_adapters import Domain
from .automation_catalog import CatalogItem, async_catalog
from .automation_editor import async_validate, block_slots, check_config, check_depth, validate_scene
from .automation_helpers import mask_result, requires_approval
from .signing import SignatureError

_NEW = re.compile(r"new_([a-f0-9]{32})")


def digest(config: dict) -> str:
    canonical = json.dumps(config, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def detail(item: CatalogItem) -> dict:
    check_depth(item.config)
    config = json.loads(json_dumps(item.config))
    check_config(config)
    return {
        "item": item.summary, "hash": digest(config),
        "config": mask_result(item.projection(config), None),
    }


def _has_placeholder(value: Any) -> bool:
    if isinstance(value, dict):
        return any(_has_placeholder(child) for child in value.values())
    if isinstance(value, list):
        return any(map(_has_placeholder, value))
    return value == "[redacted]"


def _action_leaves(blocks: Any) -> Iterator[dict]:
    """Descend exclusively through action slots, never into event or service data."""
    for block in blocks if isinstance(blocks, list) else [blocks]:
        if not isinstance(block, dict):
            continue
        children = [items for kind, _, items in block_slots(block) if kind == "actions"]
        if not children:
            yield block
        for items in children:
            yield from _action_leaves(items)


def _restore_actions(value: Any, original: Any) -> Any:
    # An unchanged action with a PIN can move between nests. Never copy a PIN
    # twice, select between ambiguous originals or re-use one on a new target.
    available: dict[str, list[dict]] = {}
    for block in _action_leaves(original):
        masked = mask_result(block, None)
        if masked != block:
            available.setdefault(digest(masked), []).append(block)
    result = deepcopy(value)
    for block in _action_leaves(result):
        if _has_placeholder(block):
            matches = available.pop(digest(block), [])
            if len(matches) != 1:
                raise SignatureError("validation_failed")
            block.update(matches[0])
    return result


def _restore(config: dict, original: dict) -> dict:
    """Keep secrets in HA, only restoring an entire unchanged block in its own section."""
    if not _has_placeholder(config):
        return config
    result = config.copy()
    for key, value in config.items():
        if not _has_placeholder(value):
            continue
        old = original.get(key)
        if key in {"action", "actions", "sequence"}:
            result[key] = _restore_actions(value, old)
        elif isinstance(value, list) and isinstance(old, list):
            available = old.copy()
            result[key] = []
            for block in value:
                if _has_placeholder(block):
                    matches = [b for b in available if mask_result({"block": b}, None)["block"] == block]
                    if len(matches) != 1:
                        raise SignatureError("validation_failed")
                    block = matches[0]
                    available.remove(block)
                result[key].append(block)
        elif key in original and mask_result({key: old}, None)[key] == value:
            result[key] = old
    if _has_placeholder(result):
        raise SignatureError("validation_failed")
    return result


def _snapshot(path: Path) -> bytes | None:
    if path.is_symlink():
        raise SignatureError("read_only_yaml")
    return path.read_bytes() if path.exists() else None


def _backup(path: Path, before: bytes) -> None:
    write_utf8_file_atomic(str(path) + ".home3d.bak", before, private=True, mode="wb")


def _commit(path: Path, before: bytes | None, data: list | dict) -> None:
    from homeassistant.components.config.view import _write

    # Also protect unrelated edits in the file during validation and backup.
    if _snapshot(path) != before:
        raise SignatureError("version_conflict")
    _write(str(path), data)


async def async_apply(
    hass: HomeAssistant, body: dict, config: dict, authorize: Callable[[], Awaitable[None]],
) -> dict:
    """Serialize across links on the same HA instance in addition to the worker lock."""
    lock = hass.data.setdefault("home3d.automation.lock", asyncio.Lock())
    async with lock:
        return await _apply(hass, body, config, authorize)


def _editor(domain: Domain):
    from homeassistant.components.automation.config import async_validate_config_item
    from homeassistant.components.config.automation import EditAutomationConfigView
    from homeassistant.components.config.scene import EditSceneConfigView
    from homeassistant.components.config.script import EditScriptConfigView
    from homeassistant.components.script.config import async_validate_config_item as validate_script
    from homeassistant.helpers import config_validation as cv

    if domain == "script":
        return EditScriptConfigView(
            domain, "config", ha_config.SCRIPT_CONFIG_PATH, cv.slug, data_validator=validate_script,
        )
    if domain == "scene":
        return EditSceneConfigView(
            domain, "config", ha_config.SCENE_CONFIG_PATH, cv.string, data_schema=validate_scene,
        )
    if domain == "automation":
        return EditAutomationConfigView(
            domain, "config", ha_config.AUTOMATION_CONFIG_PATH, cv.string,
            data_validator=async_validate_config_item,
        )
    raise SignatureError("bad_request")


def _key(item: CatalogItem, domain: Domain) -> str | None:
    # Scenes have file IDs but no trace IDs. Script IDs are mapping keys outside config.
    return item.config.get("id") if domain == "scene" else item.trace_id


def _edit_file(hass, editor, domain, data, key, original, config, create, delete) -> None:
    if domain == "script":
        if not isinstance(data, dict):
            raise SignatureError("read_only_yaml")
        if (key in data) == create or (not create and data[key] != original):
            raise SignatureError("version_conflict")
        if delete:
            editor._delete_value(hass, data, key)
        else:
            editor._write_value(hass, data, key, config)
        return

    if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
        raise SignatureError("read_only_yaml")
    indices = [i for i, row in enumerate(data) if row.get("id") == key]
    if len(indices) != (0 if create else 1) or (indices and data[indices[0]] != original):
        raise SignatureError("version_conflict")
    if delete:
        editor._delete_value(hass, data, key)
    else:
        # Passing the whole file would assign IDs to unrelated YAML-only entries.
        edited = []
        editor._write_value(hass, edited, key, config)
        if create:
            data.extend(edited)
        else:
            data[indices[0]] = edited[0]


def _scene_fingerprint(name, icon, states) -> str:
    # Compare what HA actually reproduces, ignoring State timestamps and context.
    return digest({
        "name": name, "icon": icon,
        "states": {ref: [state.state, dict(state.attributes)] for ref, state in states.items()},
    })


async def _expected_run(hass, editor, domain, key, original) -> str:
    if domain == "scene":
        scene = validate_scene(original)
        return _scene_fingerprint(scene["name"], scene.get("icon"), scene["entities"])
    # HA's loader renames nested legacy service keys in place, even in raw_config.
    validated = await editor.data_validator(hass, key, deepcopy(original))
    if validated is None or not validated.raw_config:
        raise SignatureError("unavailable")
    return digest(json.loads(json_dumps(validated.raw_config)))


async def _dispatch(hass, domain, ref, key, expected) -> None:
    component = hass.data.get(domain)
    entity = component.get_entity(ref) if component else None
    service = "trigger" if domain == "automation" else "turn_on"
    if not (entity and entity.available and hass.services.has_service(domain, service)):
        raise SignatureError("unavailable")
    if entity.unique_id != key:
        raise SignatureError("version_conflict")
    if domain == "scene":
        scene = entity.scene_config
        loaded = _scene_fingerprint(scene.name, scene.icon, scene.states)
    else:
        loaded = digest(json.loads(json_dumps(entity.raw_config)))
    if loaded != expected:
        raise SignatureError("version_conflict")
    # Do not wait for a delay or wait_for_trigger while holding the serialized write lock.
    await hass.services.async_call(domain, service, {"entity_id": ref}, blocking=False)


async def _apply(
    hass: HomeAssistant, body: dict, config: dict, authorize: Callable[[], Awaitable[None]],
) -> dict:
    target, base = body["target"], body["base_hash"]
    op = body["op"]
    domain, _, action = op.partition(".")
    editor = _editor(domain)
    if action not in {"save", "delete", "run"} and op not in {"automation.enable", "automation.disable"}:
        raise SignatureError("bad_request")
    platform = "homeassistant" if domain == "scene" else domain
    path = Path(hass.config.path(editor.path))
    before = await hass.async_add_executor_job(_snapshot, path)
    items = await async_catalog(hass, domain)
    registry = er.async_get(hass)
    original = {}
    if create := _NEW.fullmatch(target):
        if action != "save" or "id" in config:
            raise SignatureError("bad_request")
        key = create[1]
        if base != "0" * 64 or registry.async_get_entity_id(domain, platform, key):
            raise SignatureError("version_conflict")
    else:
        item = next((i for i in items if i.summary["id"] == target), None)
        if not item:
            raise SignatureError("not_found")
        key = _key(item, domain)
        blueprint = domain == "automation" and item.summary["source"] == "blueprint"
        if not item.summary["editable"] or (item.summary["source"] != "ui" and not blueprint) or not key:
            raise SignatureError("read_only_yaml")
        current = detail(item)
        if base != current["hash"]:
            return {"message": "version_conflict", "current": current}
        original = item.config
        if action == "save" and blueprint:
            instance = config.get("use_blueprint")
            if not isinstance(instance, dict) or instance.get("path") != original["use_blueprint"]["path"]:
                raise SignatureError("bad_request")
            if _has_placeholder(instance) and instance == current["config"]["use_blueprint"]:
                config = {**config, "use_blueprint": original["use_blueprint"]}
        if action == "save" and domain != "script" and config.get("id") != key:
            raise SignatureError("bad_request")
        if action in {"enable", "disable", "run"}:
            ref = item.summary["entity_id"]
            if action == "run":
                if blueprint and (await async_validate(hass, original))["issues"]:
                    raise SignatureError("validation_failed")
                expected = await _expected_run(hass, editor, domain, key, original)
            if await hass.async_add_executor_job(_snapshot, path) != before:
                raise SignatureError("version_conflict")
            await authorize()
            if registry.async_get_entity_id(domain, platform, key) != ref:
                raise SignatureError("version_conflict")
            if action == "run":
                await _dispatch(hass, domain, ref, key, expected)
                return current
            service = "turn_on" if action == "enable" else "turn_off"
            await hass.services.async_call(domain, service, {"entity_id": ref}, blocking=True)
            return await _updated(hass, domain, key)

    if action == "save":
        try:
            config = _restore(config, original)
        except SignatureError:
            return {
                "message": "validation_failed",
                "issues": [{"path": "", "message": "Replace redacted values before saving"}],
            }
        if requires_approval(op, config) and "approval" not in body:
            raise SignatureError("confirmation_required")
        check_config(config if domain == "script" else {"id": key, **config})
        if domain == "automation":
            validation = await async_validate(hass, config)
        else:
            validation = await async_validate(hass, config, domain)
        if validation["issues"]:
            return {"message": "validation_failed", "issues": validation["issues"]}
    if not hass.services.has_service(domain, "reload"):
        raise SignatureError("unsupported_ha")

    data = await editor.read_config(hass)
    _edit_file(hass, editor, domain, data, key, original, config, bool(create), action == "delete")
    if before is not None:
        await hass.async_add_executor_job(_backup, path, before)
    await authorize()
    await hass.async_add_executor_job(_commit, path, before, data)
    if action == "delete":
        if ref := registry.async_get_entity_id(domain, platform, key):
            registry.async_remove(ref)
        return {}
    args = {"id": key} if domain == "automation" else {}
    await hass.services.async_call(domain, "reload", args, blocking=True)
    return await _updated(hass, domain, key)


async def _updated(hass: HomeAssistant, domain: Domain, key: str) -> dict:
    for item in await async_catalog(hass, domain):
        if _key(item, domain) == key and item.summary["editable"]:
            return detail(item)
    raise SignatureError("unavailable")
