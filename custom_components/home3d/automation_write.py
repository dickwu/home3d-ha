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

from .automation_catalog import CatalogItem, async_catalog
from .automation_editor import async_validate, block_slots, check_config, check_depth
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
    return {"item": item.summary, "hash": digest(config), "config": mask_result(config, None)}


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
        if key in {"action", "actions"}:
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


def _commit(path: Path, before: bytes | None, data: list) -> None:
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


async def _apply(
    hass: HomeAssistant, body: dict, config: dict, authorize: Callable[[], Awaitable[None]],
) -> dict:
    from homeassistant.components.automation.config import async_validate_config_item
    from homeassistant.components.config.automation import EditAutomationConfigView
    from homeassistant.helpers import config_validation as cv

    target, base = body["target"], body["base_hash"]
    op = body["op"]
    path = Path(hass.config.path(ha_config.AUTOMATION_CONFIG_PATH))
    before = await hass.async_add_executor_job(_snapshot, path)
    items = await async_catalog(hass, "automation")
    registry = er.async_get(hass)
    original = {}
    if create := _NEW.fullmatch(target):
        if op != "automation.save" or "id" in config:
            raise SignatureError("bad_request")
        key = create[1]
        if base != "0" * 64 or registry.async_get_entity_id("automation", "automation", key):
            raise SignatureError("version_conflict")
    else:
        item = next((i for i in items if i.summary["id"] == target), None)
        if not item:
            raise SignatureError("not_found")
        if not item.summary["editable"] or item.summary["source"] != "ui" or not item.trace_id:
            raise SignatureError("read_only_yaml")
        current = detail(item)
        if base != current["hash"]:
            return {"message": "version_conflict", "current": current}
        key = item.trace_id
        original = item.config
        if op == "automation.save" and config.get("id") != key:
            raise SignatureError("bad_request")
        if op in {"automation.enable", "automation.disable", "automation.run"}:
            ref = item.summary["entity_id"]
            if op == "automation.run":
                # HA's loader renames nested legacy service keys in place, even
                # in raw_config. Reproduce that on a copy, never on the signed detail.
                validated = await async_validate_config_item(hass, key, deepcopy(original))
                if validated is None or not validated.raw_config:
                    raise SignatureError("unavailable")
                expected = json.loads(json_dumps(validated.raw_config))
            if await hass.async_add_executor_job(_snapshot, path) != before:
                raise SignatureError("version_conflict")
            await authorize()
            if registry.async_get_entity_id("automation", "automation", key) != ref:
                raise SignatureError("version_conflict")
            if op == "automation.run":
                # The editor reads disk. HA may still be executing a different version
                # until a reload, or a package may have claimed the same unique id.
                component = hass.data.get("automation")
                entity = component.get_entity(ref) if component else None
                if not (entity and entity.available and hass.services.has_service("automation", "trigger")):
                    raise SignatureError("unavailable")
                if (
                    entity.unique_id != key or entity.referenced_blueprint
                    or digest(json.loads(json_dumps(entity.raw_config))) != digest(expected)
                ):
                    raise SignatureError("version_conflict")
                # HA's manual trigger skips top-level conditions. Do not wait for a
                # delay or wait_for_trigger while holding the serialized write lock.
                await hass.services.async_call("automation", "trigger", {"entity_id": ref}, blocking=False)
                return current
            service = "turn_on" if op == "automation.enable" else "turn_off"
            await hass.services.async_call("automation", service, {"entity_id": ref}, blocking=True)
            return await _updated(hass, key)

    if op == "automation.save":
        try:
            config = _restore(config, original)
        except SignatureError:
            return {
                "message": "validation_failed",
                "issues": [{"path": "", "message": "Replace redacted values before saving"}],
            }
        if requires_approval(op, config) and "approval" not in body:
            raise SignatureError("confirmation_required")
        check_config({"id": key, **config})
        validation = await async_validate(hass, config)
        if validation["issues"]:
            return {"message": "validation_failed", "issues": validation["issues"]}
    if not hass.services.has_service("automation", "reload"):
        raise SignatureError("unsupported_ha")

    editor = EditAutomationConfigView(
        "automation", "config", ha_config.AUTOMATION_CONFIG_PATH, cv.string,
        data_validator=async_validate_config_item,
    )
    data = await editor.read_config(hass)
    if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
        raise SignatureError("read_only_yaml")
    indices = [i for i, row in enumerate(data) if row.get("id") == key]
    if len(indices) != (0 if create else 1) or (indices and data[indices[0]] != original):
        raise SignatureError("version_conflict")
    if op == "automation.delete":
        editor._delete_value(hass, data, key)
    else:
        # Edit just the row. Passing the whole file assigns IDs to unrelated YAML-only entries.
        edited = []
        editor._write_value(hass, edited, key, config)
        if create:
            data.extend(edited)
        else:
            data[indices[0]] = edited[0]
    if before is not None:
        await hass.async_add_executor_job(_backup, path, before)
    await authorize()
    await hass.async_add_executor_job(_commit, path, before, data)
    if op == "automation.delete":
        if ref := registry.async_get_entity_id("automation", "automation", key):
            registry.async_remove(ref)
        return {}
    await hass.services.async_call("automation", "reload", {"id": key}, blocking=True)
    return await _updated(hass, key)


async def _updated(hass: HomeAssistant, key: str) -> dict:
    for item in await async_catalog(hass, "automation"):
        if item.trace_id == key and item.summary["editable"]:
            return detail(item)
    raise SignatureError("unavailable")
