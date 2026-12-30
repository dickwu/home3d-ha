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


@pytest.fixture(params=["script", "scene"])
async def library(request, hass, tmp_path):
    from homeassistant.setup import async_setup_component

    domain = request.param
    path = tmp_path / f"{domain}s.yaml"
    hass.config.config_dir = str(tmp_path)
    (tmp_path / "configuration.yaml").write_text(f"{domain}: !include {path.name}\n")
    path.write_text("{}\n" if domain == "script" else "[]\n")
    assert await async_setup_component(hass, domain, {domain: {} if domain == "script" else []})
    await hass.async_block_till_done()
    return domain, path, deepcopy(SCRIPT if domain == "script" else SCENE)


async def apply(hass, domain, action, config=None, saved=None, suffix="a", authorize=None):
    from unittest.mock import AsyncMock

    from custom_components.home3d.automation_write import async_apply

    body = {
        "op": f"{domain}.{action}",
        "target": saved["item"]["id"] if saved else "new_" + suffix * 32,
        "base_hash": saved["hash"] if saved else "0" * 64,
    }
    if action == "run":
        body["approval"] = {}
    return await async_apply(hass, body, config or {}, authorize or AsyncMock())


async def test_lifecycle(library, hass):
    from custom_components.home3d.automation_catalog import async_catalog

    domain, path, config = library
    original = path.read_bytes()
    saved = await apply(hass, domain, "save", config)
    assert saved["config"] == (config if domain == "script" else {"id": "a" * 32, **config})
    assert saved["item"]["editable"]
    assert path.with_suffix(".yaml.home3d.bak").read_bytes() == original
    with pytest.raises(SignatureError, match="version_conflict"):
        await apply(hass, domain, "save", config)
    duplicate = await apply(hass, domain, "save", config, suffix="b")
    assert duplicate["item"]["id"] != saved["item"]["id"]
    assert len(await async_catalog(hass, domain)) == 2
    changed = deepcopy(saved["config"])
    if domain == "script":
        changed["mode"] = "parallel"
        changed["fields"]["shade"]["default"] = "green"
        changed["sequence"].append({"delay": 2})
    else:
        changed["entities"]["light.entry"]["brightness"] = 200
        del changed["entities"]["light.hall"]
    updated = await apply(hass, domain, "save", changed, saved)
    assert updated["config"] == changed
    assert updated["hash"] != saved["hash"]
    before = path.read_bytes()
    for action in ("save", "run", "delete"):
        result = await apply(hass, domain, action, saved=saved)
        assert result == {"message": "version_conflict", "current": updated}
    invalid = changed | ({"mode": "invalid"} if domain == "script" else {"entities": {"bad id": False}})
    result = await apply(hass, domain, "save", invalid, updated)
    assert result["message"] == "validation_failed"
    assert path.read_bytes() == before
    assert await apply(hass, domain, "delete", saved=updated) == {}
    await hass.async_block_till_done()
    item, = await async_catalog(hass, domain)
    assert item.summary["id"] == duplicate["item"]["id"]


async def test_run_only_the_current_loaded_entity(library, hass, monkeypatch):
    import json
    from unittest.mock import AsyncMock

    domain, path, config = library
    saved = await apply(hass, domain, "save", config)
    call = AsyncMock()
    monkeypatch.setattr(hass.services.__class__, "async_call", call)
    result = await apply(hass, domain, "run", saved=saved)
    assert result["hash"] == saved["hash"]
    call.assert_awaited_once_with(
        domain, "turn_on", {"entity_id": saved["item"]["entity_id"]}, blocking=False,
    )
    if domain == "script":
        changed = {"a" * 32: config | {"sequence": [{"delay": 2}]}}
    else:
        changed = [saved["config"] | {"entities": {"light.hall": "on"}}]
    path.write_text(json.dumps(changed))
    conflict = await apply(hass, domain, "run", saved=saved)
    assert conflict["message"] == "version_conflict"
    with pytest.raises(SignatureError, match="version_conflict"):
        await apply(hass, domain, "run", saved=conflict["current"])
    assert call.await_count == 1


async def test_write_rechecks_authority_and_file(library, hass):
    domain, path, config = library
    original = path.read_bytes()

    async def revoke():
        raise SignatureError("forbidden")

    with pytest.raises(SignatureError, match="forbidden"):
        await apply(hass, domain, "save", config, authorize=revoke)
    assert path.read_bytes() == original

    async def edit():
        path.write_bytes(b"# Simultaneous edit\n" + original)

    with pytest.raises(SignatureError, match="version_conflict"):
        await apply(hass, domain, "save", config, authorize=edit)
    assert path.read_bytes() == b"# Simultaneous edit\n" + original


async def test_signed_save_and_run_retry(library, start, hass):
    from .test_automation import approved, command, edit

    domain, _, _ = library
    rig = await start()
    if domain == "script":
        config = SCRIPT | {"sequence": [{"action": "lock.unlock", "target": {"entity_id": "lock.front"}}]}
    else:
        config = SCENE | {"entities": {"lock.front": "unlocked"}}
    create = command(rig, config, op=f"{domain}.save", target="new_" + "3" * 32, base_hash="0" * 64)
    assert (await edit(rig, create))["error"] == "confirmation_required"
    signed = approved(rig, create, nonce="save")
    result = await edit(rig, signed)
    assert "data" in result, result
    saved = result["data"]
    assert (await edit(rig, signed))["data"] == saved
    # Capture the fixed service invocation at HA's service registry boundary.
    calls = []
    hass.services.async_register(domain, "turn_on", calls.append)
    run = command(rig, op=f"{domain}.run", target=saved["item"]["id"], base_hash=saved["hash"])
    proof = approved(rig, run, nonce="run")
    assert (await edit(rig, proof | {"base_hash": "0" * 64}))["error"] == "bad_signature"
    assert not calls
    for _ in range(2):
        assert (await edit(rig, proof))["data"]["hash"] == saved["hash"]
    await hass.async_block_till_done()
    call, = calls
    assert call.data == {"entity_id": saved["item"]["entity_id"]}
    replay = approved(rig, run | {"command_id": "another"}, nonce="run")
    assert (await edit(rig, replay))["error"] == "replayed"
