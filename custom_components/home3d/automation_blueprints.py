"""Automation blueprints. Resolve instances exclusively from HA's installed catalog."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from copy import deepcopy

import aiohttp
import yaml
from homeassistant.components.automation.config import AUTOMATION_BLUEPRINT_SCHEMA
from homeassistant.components.automation.helpers import async_get_blueprints
from homeassistant.components.blueprint.errors import FileAlreadyExists
from homeassistant.components.blueprint.models import Blueprint, BlueprintInputs
from homeassistant.components.blueprint.schemas import BLUEPRINT_INSTANCE_FIELDS
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.json import json_dumps
from homeassistant.util import yaml as ha_yaml

from .automation_editor import MAX_CONFIG, MAX_DEPTH, check_config, check_depth
from .automation_helpers import mask_result
from .signing import SignatureError

_RAW = re.compile(r"https://raw\.githubusercontent\.com/(?:[A-Za-z0-9._-]+/){3,}[A-Za-z0-9._-]+\.yaml")


def check_url(url: str) -> None:
    if (
        not isinstance(url, str) or len(url) > 2048 or not _RAW.fullmatch(url)
        or any(part in {".", "..", ".yaml"} for part in url.split("/"))
    ):
        raise SignatureError("bad_request")


async def _download(url: str) -> bytes:
    # No ambient cookies, proxy credentials, automatic decompression or redirects.
    async with (
        asyncio.timeout(12),
        aiohttp.ClientSession(auto_decompress=False, cookie_jar=aiohttp.DummyCookieJar()) as session,
        session.get(url, allow_redirects=False, headers={"Accept-Encoding": "identity"}) as response,
    ):
        if response.status != 200 or response.headers.get("Content-Encoding", "identity") != "identity":
            raise SignatureError("bad_request")
        data = bytearray()
        async for chunk in response.content.iter_chunked(16384):
            if len(data) + len(chunk) > MAX_CONFIG:
                raise SignatureError("bad_request")
            data.extend(chunk)
        return bytes(data)


def _parse(raw: bytes) -> Blueprint:
    if len(raw) > MAX_CONFIG:
        raise SignatureError("bad_request")
    source = raw.decode("utf-8")
    # Inspect events before HA's loader can resolve includes, secrets or environment variables.
    depth = 0
    for event in yaml.parse(source, Loader=yaml.SafeLoader):
        if getattr(event, "tag", None) not in (None, "!input") or getattr(event, "anchor", None):
            raise SignatureError("bad_request")
        if isinstance(event, yaml.events.CollectionStartEvent):
            depth += 1
            if depth > MAX_DEPTH:
                raise SignatureError("bad_request")
        elif isinstance(event, yaml.events.CollectionEndEvent):
            depth -= 1
    data = ha_yaml.parse_yaml(source)
    if not isinstance(data, dict) or "use_blueprint" in data:
        raise SignatureError("bad_request")
    blueprint = Blueprint(data, expected_domain="automation", schema=AUTOMATION_BLUEPRINT_SCHEMA)
    if blueprint.validate():
        raise SignatureError("unsupported_ha")
    return blueprint


def secret_inputs(blueprint: Blueprint) -> frozenset[str]:
    """An author can wire an innocuously named !input straight to alarm data.code."""
    secret = set()

    def visit(node):
        if isinstance(node, list):
            for item in node:
                visit(item)
        elif isinstance(node, dict):
            for key, value in node.items():
                if isinstance(key, str) and mask_result({key: None}, None)[key] == "[redacted]":
                    secret.update(ha_yaml.extract_inputs(value))
                else:
                    visit(value)

    for key, spec in blueprint.inputs.items():
        selector = (spec or {}).get("selector", {})
        if (selector.get("text") or {}).get("type") == "password":
            secret.add(key)
    visit(blueprint.data)
    return frozenset(secret)


def _describe(path: str, blueprint: Blueprint) -> dict:
    inputs = []
    private = secret_inputs(blueprint)
    for key, spec in blueprint.inputs.items():
        spec = spec or {}
        row = {"key": key, "name": spec.get("name", key), "required": "default" not in spec}
        for field in ("description", "selector", "default"):
            if field in spec:
                row[field] = spec[field]
        if "default" in row and (
            key in private or mask_result({key: row["default"]}, None)[key] != row["default"]
        ):
            del row["default"]
        inputs.append(row)
    result = {"path": path, "name": blueprint.name, "inputs": inputs}
    if description := blueprint.metadata.get("description"):
        result["description"] = description
    result = mask_result(json.loads(json_dumps(result)), None)
    check_config(result)
    return result


async def async_list(hass) -> dict:
    items = await async_get_blueprints(hass).async_get_blueprints()
    return {"items": [_describe(path, bp) for path, bp in sorted(items.items()) if isinstance(bp, Blueprint)]}


async def async_import(hass, url, authorize) -> dict:
    check_url(url)
    store = async_get_blueprints(hass)
    # Only a plugin-generated filename is ever passed to HA.
    path = "home3d_" + hashlib.sha256(url.encode()).hexdigest() + ".yaml"
    try:
        blueprint = await hass.async_add_executor_job(_parse, await _download(url))
        blueprint.update_metadata(source_url=url)
        description = _describe(path, blueprint)
        if await hass.async_add_executor_job((store.blueprint_folder / path).is_symlink):
            raise SignatureError("version_conflict")
        await authorize()
        await store.async_add_blueprint(blueprint, path, allow_override=False)
    except FileAlreadyExists as err:
        raise SignatureError("version_conflict") from err
    except (aiohttp.ClientError, TimeoutError, OSError) as err:
        raise SignatureError("unavailable") from err
    except (ValueError, TypeError, yaml.YAMLError, HomeAssistantError) as err:
        raise SignatureError("validation_failed") from err
    return description


class MissingInputs(ValueError):
    def __init__(self, missing: list[str]) -> None:
        self.missing = missing


async def async_substitute(hass, config: dict) -> dict:
    instance = BLUEPRINT_INSTANCE_FIELDS(deepcopy(config))
    catalog = await async_get_blueprints(hass).async_get_blueprints()
    blueprint = catalog.get(instance["use_blueprint"]["path"])
    if not isinstance(blueprint, Blueprint) or blueprint.validate():
        raise SignatureError("validation_failed")
    inputs = BlueprintInputs(blueprint, instance)
    missing = set(blueprint.inputs) - inputs.inputs_with_default.keys()
    if missing:
        raise MissingInputs(sorted(missing))
    inputs.validate()
    expanded = inputs.async_substitute()
    check_depth(expanded)
    result = json.loads(json_dumps(expanded))
    check_config(result)
    return result
