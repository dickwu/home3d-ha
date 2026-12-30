"""Automation tunnel guards against a local HA fixture and a signed mock backend."""

import hashlib
import json
import secrets
import time

import pytest

from custom_components.home3d.signing import (
    DOMAIN_APPROVAL,
    DOMAIN_AUTOMATION,
    DOMAIN_GROUPING,
    b64u,
    p256_sign,
    tlv,
)

from .conftest import OWNER, RESIDENT, member, members, quiet, reload


@pytest.fixture
async def rig(start):
    return await start(policy_members=members(admin=member("admin", "resident")))


async def query(rig, op, actor=RESIDENT, **args):
    request_id = secrets.token_hex(10)
    await rig.backend.send({
        "type": "automation.query", "member_id": actor, "device_id": rig.owner.device_id,
        "request_id": request_id, "op": op, "args": args,
    })
    return await rig.backend.wait("automation.result", request_id=request_id)


def command(rig, config=None, **over):
    raw = json.dumps(config or {}, separators=(",", ":"))
    return {
        "link_id": rig.backend.link_id, "tunnel_epoch": rig.backend.epoch,
        "policy_epoch": 5, "actor": OWNER, "device_id": rig.owner.device_id,
        "command_id": secrets.token_hex(10), "expires_at": int(time.time()) + 90,
        "op": "automation.save", "target": "auto_1", "base_hash": "a" * 64,
        "payload_json": raw, "payload_hash": b64u(hashlib.sha256(raw.encode()).digest()),
    } | over


def approved(rig, body, nonce="nonce_1", ttl=30):
    expires = int(time.time()) + ttl
    message = tlv(DOMAIN_APPROVAL, {
        "home_id": rig.backend.home_id, "link_id": rig.backend.link_id, "member_id": OWNER,
        "device_id": rig.owner.device_id, "command_id": body["command_id"],
        "entity_id": body["target"], "action": body["op"],
        "params": {"base_hash": body["base_hash"], "payload_hash": body["payload_hash"]},
        "nonce": nonce, "expires_at": expires,
    })
    return body | {"approval": {
        "nonce": nonce, "expires_at": expires, "sig": p256_sign(rig.owner.approval_key, message),
    }}


async def submit(rig, body):
    await rig.backend.send({
        "type": "automation.execute", "command": rig.backend.env(DOMAIN_AUTOMATION, body),
    })
    result = await rig.backend.wait("automation.result", command_id=body["command_id"])
    assert not rig.calls
    return result["error"]


async def test_member_queries_and_strict_args(rig, monkeypatch):
    probe = await query(rig, "capabilities")
    assert probe["data"]["supported"]
    for op, args in [
        ("trace.get", {"id": "a", "run_id": "1"}), ("script.get", {"id": "script_1"}),
        ("related", {"entity_id": "light.hidden"}),
    ]:
        assert (await query(rig, op, **args))["error"] == "not_found"
    for op in ("automation.list", "scene.list", "script.list"):
        assert (await query(rig, op))["data"] == {"items": []}
    assert (await query(rig, "blueprint.list"))["error"] == "forbidden"
    assert (await query(rig, "device-automations", device_id="ha_1"))["error"] == "forbidden"
    assert (await query(rig, "device-automations", actor=OWNER, device_id="ha_1"))["error"] == "not_found"
    assert (await query(rig, "device-automations", actor=OWNER, entity_id="light.kitchen"))["data"]
    for op, args in [
        ("service.call", {}), ("automation.save", {}), ("automation.get", {"id": "../secret"}),
        ("capabilities", {"path": "/api"}), ("trace.get", {"id": "a"}), ("related", {"entity_id": 1}),
    ]:
        assert (await query(rig, op, **args))["error"] == "bad_request"
    assert (await query(rig, "validate", config={}))["error"] == "forbidden"
    assert (await query(rig, "validate", actor=OWNER, config={}))["data"]["issues"]
    assert (await query(rig, "capabilities", actor="stranger"))["error"] == "not_member"
    monkeypatch.setattr("custom_components.home3d.automation.capabilities", lambda _: {
        "entity_id": "light.hidden", "state": "secret",
    })
    assert "secret" not in str(await query(rig, "capabilities"))


@pytest.mark.parametrize(("over", "error"), [
    ({"actor": RESIDENT}, "forbidden"),
    ({"actor": "admin"}, "not_found"),
    ({"policy_epoch": 4}, "stale_policy"),
    ({"tunnel_epoch": 0}, "stale_epoch"),
    ({"link_id": "another"}, "wrong_link"),
    ({"expires_at": 1}, "expired"),
    ({"expires_at": 9999999999}, "bad_request"),
    ({"op": "homeassistant.restart"}, "bad_request"),
    ({"op": "script.enable"}, "bad_request"),
    ({"payload_hash": "bad"}, "bad_request"),
    ({"path": "/api"}, "bad_request"),
    ({"target": "../secret"}, "bad_request"),
    ({"op": "automation.run"}, "confirmation_required"),
])
async def test_signed_write_guards(rig, over, error):
    assert await submit(rig, command(rig, **over)) == error


async def test_config_limits_and_payload_shape(rig):
    config = {"text": "x" * 262144}
    assert await submit(rig, command(rig, config)) == "bad_request"
    assert await submit(rig, command(rig, {"x": 1}, op="automation.delete")) == "bad_request"
    nested = {}
    for _ in range(20):
        nested = {"x": nested}
    assert await submit(rig, command(rig, nested)) == "bad_request"
    assert (await query(rig, "validate", actor=OWNER, config=nested))["error"] == "bad_request"


async def test_sensitive_approval_and_idempotent_retries(rig):
    body = command(rig, {"actions": [{"choose": [{"sequence": [{"service": "lock.unlock"}]}]}]})
    assert await submit(rig, body) == "confirmation_required"
    assert await submit(rig, approved(rig, body, ttl=-1)) == "expired"
    signed = approved(rig, body)
    assert await submit(rig, signed | {"target": "swapped"}) == "bad_signature"
    assert await submit(rig, signed | {"base_hash": "b" * 64}) == "bad_signature"
    assert await submit(rig, signed) == "not_found"
    assert await submit(rig, signed) == "not_found"
    assert await submit(rig, signed | {"target": "changed"}) == "replayed"
    assert await submit(rig, approved(rig, command(rig, op="scene.run"))) == "replayed"
    await reload(rig)
    await rig.backend.wait("policy.applied")
    signed["tunnel_epoch"] = rig.backend.epoch
    assert await submit(rig, signed | {"target": "changed"}) == "replayed"
    assert await submit(rig, signed) == "not_found"


async def test_remote_revocation_wrong_domain_and_limits(rig, monkeypatch):
    await rig.backend.send({
        "type": "automation.execute", "command": rig.backend.env(DOMAIN_GROUPING, command(rig)),
    })
    await quiet(rig.backend, "automation.result")
    await rig.engine.async_set_remote_access(False)
    assert (await query(rig, "capabilities"))["error"] == "forbidden"
    assert await submit(rig, command(rig)) == "forbidden"
    await rig.engine.async_set_remote_access(True)
    monkeypatch.setattr("custom_components.home3d.automation.WRITES_PER_MINUTE", 1)
    body = command(rig)
    assert await submit(rig, body) == "not_found"
    assert await submit(rig, body) == "not_found"
    assert await submit(rig, command(rig)) == "rate_limited"
    revocations = rig.backend.revocations(1, [rig.owner.device_id], [])
    await rig.backend.send({"type": "revocations.push", "revocations": revocations})
    assert await submit(rig, body) == "revoked"
    assert (await query(rig, "capabilities"))["error"] == "revoked"


async def test_policy_rechecked_after_lock(rig, monkeypatch):
    from contextlib import asynccontextmanager

    bridge = rig.engine.tunnel.automation
    lock = bridge._lock
    newer = rig.backend.policy(6, members())

    @asynccontextmanager
    async def after_wait():
        async with lock:
            rig.engine.store.apply_policy(newer)
            yield

    monkeypatch.setattr(bridge, "_lock", after_wait())
    assert await submit(rig, command(rig)) == "stale_policy"
    assert not bridge.results


async def test_member_catalog_detail_and_history(rig, tmp_path):
    from homeassistant.components.trace.const import DATA_TRACE, DATA_TRACES_RESTORED
    from homeassistant.components.trace.models import ActionTrace, TraceBuckets
    from homeassistant.core import Context

    hass = rig.hass
    hass.config.config_dir = str(tmp_path)
    config = {
        "id": "night",
        "alias": "Night",
        "actions": [
            {"action": "light.turn_on", "target": {"entity_id": "light.hidden"},
             "data": {"brightness": 194, "name": "classified"}},
            {"action": "light.turn_off", "target": {"entity_id": "light.kitchen"}},
            {"data": {"code": "1122"}},
        ],
    }
    (tmp_path / "automations.yaml").write_text(json.dumps([config]))
    hass.states.async_set("automation.night", "on", {"id": "night", "friendly_name": "Night"})
    hass.states.async_set("automation.hidden_light", "off", {"friendly_name": "Hidden light"})
    listing = (await query(rig, "automation.list"))["data"]["items"]
    assert "hidden_light" not in str(listing)
    assert len(listing) == 2 and not any(row["editable"] for row in listing)
    assert {row["name"] for row in listing} == {"[redacted]", "Night"}
    item = next(row for row in listing if row["name"] == "Night")
    member_detail = (await query(rig, "automation.get", id=item["id"]))["data"]
    assert member_detail["item"] == item
    assert all(v not in str(member_detail) for v in ("light.hidden", "classified", "194,", "1122"))
    assert member_detail["config"]["actions"][1] == config["actions"][1]
    for actor in (OWNER, "admin"):
        detail = (await query(rig, "automation.get", actor=actor, id=item["id"]))["data"]
        assert detail["item"]["editable"] and detail["hash"] == member_detail["hash"]
        assert detail["config"]["actions"][0] == config["actions"][0]
        assert "1122" not in str(detail["config"])
    hass.config.components.add("trace")
    hass.data[DATA_TRACES_RESTORED] = True
    trace = ActionTrace("night", config, None, Context())
    trace.finished()
    hass.data[DATA_TRACE] = {
        "automation.night": TraceBuckets(runs={trace.run_id: trace}, not_triggered={})
    }
    history = (await query(rig, "trace.list", id=item["id"]))["data"]
    run = (await query(rig, "trace.get", id=item["id"], run_id=trace.run_id))["data"]
    assert history["runs"] == [run["run"]]
    assert run["run"]["run_id"] == trace.run_id
    assert "light.hidden" not in str(run)
    assert (await query(rig, "trace.get", id=item["id"], run_id="other"))["error"] == "not_found"
    assert not rig.calls


async def test_related_rechecks_visibility_after_search(rig, monkeypatch):
    async def search(hass, entity_id):
        assert entity_id == "light.kitchen"
        restricted = members(**{RESIDENT: member("adult", "resident", {})})
        policy = rig.backend.policy(6, restricted)
        await rig.engine._async_on_worker(lambda: rig.engine.store.apply_policy(policy))
        return []

    monkeypatch.setattr("custom_components.home3d.automation.async_related_items", search)
    assert (await query(rig, "related", entity_id="light.kitchen"))["error"] == "not_found"


async def edit(rig, body):
    await rig.backend.send({
        "type": "automation.execute", "command": rig.backend.env(DOMAIN_AUTOMATION, body),
    })
    return await rig.backend.wait("automation.result", command_id=body["command_id"])


@pytest.fixture
async def editor(rig, tmp_path):
    from homeassistant.setup import async_setup_component

    hass = rig.hass
    hass.config.config_dir = str(tmp_path)
    (tmp_path / "configuration.yaml").write_text("automation: !include automations.yaml\n")
    (tmp_path / "automations.yaml").write_text("[]\n")
    assert await async_setup_component(hass, "automation", {"automation": []})
    await hass.async_block_till_done()
    return rig


async def test_editor_lifecycle(editor, tmp_path):
    rig = editor
    path = tmp_path / "automations.yaml"
    config = {"alias": "Fixture", "trigger": [{"platform": "event", "event_type": "p2_fixture"}],
              "action": [{"service": "light.turn_on", "data": {"extra_key": {"keep": ["x", True]}}}]}
    create = command(rig, config, target="new_" + "1" * 32, base_hash="0" * 64)
    first = await edit(rig, create)
    assert "data" in first, first
    saved = first["data"]
    assert saved["config"] == config | {"id": "1" * 32}
    assert saved["item"]["enabled"]
    assert (tmp_path / "automations.yaml.home3d.bak").read_text() == "[]\n"
    assert (await edit(rig, create))["data"] == saved
    assert (await edit(rig, create | {"command_id": "collision"}))["error"] == "version_conflict"
    args = {"target": saved["item"]["id"], "base_hash": saved["hash"]}
    for op, expected in [("disable", False), ("enable", True)]:
        result = await edit(rig, command(rig, op=f"automation.{op}", **args))
        assert result["data"]["item"]["enabled"] is expected
    old = path.read_bytes()
    bad = saved["config"] | {"trigger": [{"platform": "state", "entity_id": "bad ref"}]}
    result = await edit(rig, command(rig, bad, **args))
    assert result["data"]["message"] == "validation_failed"
    assert result["data"]["issues"][0]["path"].startswith("trigger.0")
    assert path.read_bytes() == old
    updated = saved["config"] | {"alias": "Updated"}
    after = (await edit(rig, command(rig, updated, **args)))["data"]
    assert after["config"] == updated
    assert after["hash"] != saved["hash"]
    stale = (await edit(rig, command(rig, saved["config"], **args)))["data"]
    assert stale == {"message": "version_conflict", "current": after}
    args["base_hash"] = after["hash"]
    assert (await edit(rig, command(rig, op="automation.delete", **args)))["data"] == {}
    await rig.hass.async_block_till_done()
    assert (await query(rig, "automation.list", actor=OWNER))["data"]["items"] == []
    assert "Fixture" not in str(rig.engine.tunnel.automation.results)
    assert not rig.calls


async def test_sensitive_save_keeps_redacted_alarm_code_in_ha(editor, tmp_path):
    rig = editor
    config = {"alias": "Alarm", "triggers": [],
              "actions": [{"action": "alarm_control_panel.alarm_disarm", "data": {"code": "7159"}}]}
    request = command(rig, config, target="new_" + "2" * 32, base_hash="0" * 64)
    assert (await edit(rig, request))["error"] == "confirmation_required"
    signed = approved(rig, request)
    first = await edit(rig, signed)
    assert "7159" not in str(first)
    saved = first["data"]
    masked = saved["config"] | {"alias": "Alarm updated"}
    update = command(rig, masked, target=saved["item"]["id"], base_hash=saved["hash"])
    assert (await edit(rig, update))["error"] == "confirmation_required"
    assert (await edit(rig, approved(rig, update, nonce="nonce_2")))["data"]["config"] == masked
    text = (tmp_path / "automations.yaml").read_text()
    assert "7159" in text and "[redacted]" not in text
    assert "7159" not in str(rig.engine.tunnel.automation.results)
    assert not rig.calls


async def test_new_editor_default_and_duplicate(editor):
    rig = editor
    config = {"alias": "Kitchen", "triggers": [{"trigger": "state", "entity_id": "light.kitchen"}],
              "conditions": [], "actions": []}
    validation = await query(rig, "validate", actor=OWNER, config=config)
    assert validation["data"] == {"issues": [], "sensitive": []}
    ids = set()
    for suffix in ("3", "4"):
        request = command(rig, config, actor="admin", target="new_" + suffix * 32, base_hash="0" * 64)
        result = await edit(rig, request)
        saved = result["data"]
        assert saved["config"] == config | {"id": suffix * 32}
        ids.add(saved["item"]["id"])
    assert len(ids) == 2
    assert not rig.calls


async def test_read_only_and_tampered_ids(editor):
    rig = editor
    rig.hass.states.async_set("automation.package", "on", {"id": "standalone"})
    listing = (await query(rig, "automation.list", actor=OWNER))["data"]["items"]
    item, = listing
    for op in ("save", "delete", "disable", "enable"):
        request = command(rig, target=item["id"], op=f"automation.{op}")
        assert (await edit(rig, request))["error"] == "read_only_yaml"
    config = {"id": "standalone", "alias": "Changed", "triggers": [], "actions": []}
    request = command(rig, config, target="new_" + "3" * 32, base_hash="0" * 64)
    assert (await edit(rig, request))["error"] == "bad_request"
    assert not rig.calls


@pytest.mark.parametrize("race", ["policy", "file"])
async def test_no_mutation_if_preconditions_change_during_validation(editor, tmp_path, monkeypatch, race):
    from custom_components.home3d import automation_write

    rig = editor
    path = tmp_path / "automations.yaml"
    validate = automation_write.async_validate

    async def during_validation(hass, config):
        if race == "policy":
            policy = rig.backend.policy(6, members())
            await rig.engine._async_on_worker(lambda: rig.engine.store.apply_policy(policy))
        else:
            path.write_text("# Edited in HA\n[]\n")
        return await validate(hass, config)

    monkeypatch.setattr(automation_write, "async_validate", during_validation)
    config = {"alias": "Fixture", "triggers": [], "actions": []}
    request = command(rig, config, target="new_" + "1" * 32, base_hash="0" * 64)
    result = await edit(rig, request)
    assert result["error"] == ("stale_policy" if race == "policy" else "version_conflict")
    assert path.read_text() == ("[]\n" if race == "policy" else "# Edited in HA\n[]\n")


@pytest.fixture
async def runnable(editor):
    config = {
        "alias": "P3 manual", "trigger": [],
        "condition": [{"condition": "template", "value_template": "{{ false }}"}],
        "action": [{"if": "{{ true }}", "then": [{"repeat": {"count": 1, "sequence": [
            {"service": "lock.unlock", "target": {"entity_id": "lock.front"}},
        ]}}]}],
    }
    save = command(editor, config, target="new_" + "a" * 32, base_hash="0" * 64)
    assert (await edit(editor, save))["error"] == "confirmation_required"
    saved = (await edit(editor, approved(editor, save, nonce="save")))["data"]
    return saved, command(editor, op="automation.run", target=saved["item"]["id"], base_hash=saved["hash"])


async def test_manual_run_approval_and_retry(editor, runnable, tmp_path):
    rig = editor
    saved, run = runnable
    before = (tmp_path / "automations.yaml").read_bytes()
    signed = approved(rig, run)
    for body, error in [
        (run, "confirmation_required"),
        (signed | {"actor": RESIDENT}, "forbidden"),
        (signed | {"actor": "admin"}, "not_approver"),
        (signed | {"target": "other"}, "bad_signature"),
        (signed | {"base_hash": "c" * 64}, "bad_signature"),
        (approved(rig, run, ttl=-1), "expired"),
        (signed | {"op": "automation.disable"}, "bad_signature"),
        (command(rig, {"skip_condition": True}, op="automation.run"), "bad_request"),
    ]:
        assert (await edit(rig, body))["error"] == error
    assert not rig.calls
    result = await edit(rig, signed)
    assert result.get("data") == saved, result
    await rig.hass.async_block_till_done()
    assert (await edit(rig, signed))["data"]["hash"] == saved["hash"]
    replay = approved(rig, run | {"command_id": "another"})
    assert (await edit(rig, replay))["error"] == "replayed"
    await rig.hass.async_block_till_done()
    call, = rig.calls
    assert (call.domain, call.service, call.data["entity_id"]) == ("lock", "unlock", ["lock.front"])
    assert (tmp_path / "automations.yaml").read_bytes() == before
    assert "unlock" not in str(rig.engine.tunnel.automation.results)


async def test_manual_run_rejects_stale_file_and_unloaded_changes(editor, runnable, tmp_path):
    rig = editor
    saved, run = runnable
    changed = saved["config"] | {"action": []}
    (tmp_path / "automations.yaml").write_text(json.dumps([changed]))
    conflict = (await edit(rig, approved(rig, run)))["data"]
    assert conflict["message"] == "version_conflict"
    assert conflict["current"]["config"] == changed
    fresh = run | {"command_id": "fresh", "base_hash": conflict["current"]["hash"]}
    assert (await edit(rig, approved(rig, fresh, nonce="fresh")))["error"] == "version_conflict"
    await rig.hass.async_block_till_done()
    assert not rig.calls


@pytest.mark.parametrize("error", ["stale_policy", "forbidden", "offline"])
async def test_manual_run_rechecks_access_before_dispatch(editor, runnable, monkeypatch, error):
    from custom_components.home3d import automation_write

    rig = editor
    _, run = runnable
    catalog = automation_write.async_catalog

    async def revoke_during_read(hass, domain):
        items = await catalog(hass, domain)
        if error == "stale_policy":
            policy = rig.backend.policy(6, members())
            await rig.engine._async_on_worker(lambda: rig.engine.store.apply_policy(policy))
        elif error == "forbidden":
            await rig.engine.async_set_remote_access(False)
        else:
            await rig.engine._async_on_worker(lambda: rig.engine.tunnel_state(connected=False))
        return items

    monkeypatch.setattr(automation_write, "async_catalog", revoke_during_read)
    assert (await edit(rig, approved(rig, run)))["error"] == error
    await rig.hass.async_block_till_done()
    assert not rig.calls


async def test_moving_nested_alarm_action_does_not_export_or_lose_pin(editor, tmp_path):
    rig = editor
    step = {"service": "alarm_control_panel.alarm_disarm", "data": {"code": "7149"}}
    config = {"alias": "Alarm", "triggers": [], "actions": [
        {"choose": [{"conditions": "{{ true }}", "sequence": [step]}]},
        {"repeat": {"count": 1, "sequence": []}},
    ]}
    request = command(rig, config, target="new_" + "5" * 32, base_hash="0" * 64)
    saved = (await edit(rig, approved(rig, request)))["data"]
    assert "7149" not in str(saved)
    moved = saved["config"]
    sequence = moved["actions"][0]["choose"][0]["sequence"]
    moved["actions"][1]["repeat"]["sequence"].append({"parallel": [sequence.pop()]})
    update = command(rig, moved, target=saved["item"]["id"], base_hash=saved["hash"])
    assert (await edit(rig, update))["error"] == "confirmation_required"
    result = await edit(rig, approved(rig, update, nonce="move"))
    assert result["data"]["config"] == moved
    text = (tmp_path / "automations.yaml").read_text()
    assert "7149" in text and "[redacted]" not in text
    assert not rig.calls


@pytest.mark.parametrize(("domain", "config"), [
    ("script", {"sequence": [{"action": "lock.unlock", "target": {"entity_id": "lock.front"}}]}),
    ("scene", {"name": "Gate", "entities": {"switch.gate": "on"}}),
])
async def test_script_scene_boundaries(rig, domain, config):
    assert (await query(rig, "validate", config=config, domain=domain))["error"] == "forbidden"
    for invalid in ("service", None, [], "SCRIPT"):
        result = await query(rig, "validate", actor=OWNER, domain=invalid, config=config)
        assert result["error"] == "bad_request"
    for suffix in ("save", "delete", "run"):
        assert await submit(rig, command(rig, op=f"{domain}.{suffix}", actor=RESIDENT)) == "forbidden"
    assert await submit(rig, command(rig, op=f"{domain}.run")) == "confirmation_required"
    assert await submit(rig, command(rig, config, op=f"{domain}.save")) == "confirmation_required"
    assert await submit(rig, command(rig, config, op=f"{domain}.run")) == "bad_request"
    result = await query(rig, "validate", actor=OWNER, domain=domain, config=config)
    assert result["data"]["sensitive"] and not result["data"]["issues"]


async def test_blueprint_lifecycle(editor, monkeypatch, tmp_path):
    from unittest.mock import AsyncMock

    from custom_components.home3d import automation_blueprints as bp

    rig = editor
    url = "https://raw.githubusercontent.com/demo/repo/main/alarm.yaml"
    download = AsyncMock(return_value=b"""
blueprint:
  name: Event light
  domain: automation
  input:
    devices:
      name: Devices
      input:
        lamp:
          name: Lamp
          selector:
            entity:
              domain: light
        entry:
          default: "default-pin"
        level:
          default: 128
          selector:
            number:
              min: 1
              max: 255
triggers:
  - trigger: event
    event_type: home3d_fixture
actions:
  - action: light.turn_on
    target:
      entity_id: !input lamp
    data:
      brightness: !input level
  - action: alarm_control_panel.alarm_disarm
    data:
      code: !input entry
""")
    monkeypatch.setattr(bp, "_download", download)
    add = command(rig, {"url": url}, op="blueprint.import", target="automation", base_hash="0" * 64)
    assert (await edit(rig, add | {"actor": RESIDENT}))["error"] == "forbidden"
    assert (await edit(rig, add | {"target": "bad"}))["error"] == "bad_request"
    download.assert_not_called()
    installed = await edit(rig, add)
    assert "data" in installed, installed
    item = installed["data"]
    assert item["inputs"][0]["selector"]["entity"]
    assert "default" not in item["inputs"][1]
    assert item["inputs"][2]["default"] == 128
    assert item["inputs"][0]["required"] and not item["inputs"][1]["required"]
    assert (await edit(rig, add))["data"] == item
    download.assert_awaited_once_with(url)
    assert "private-pin" not in str(item)
    assert url not in str(rig.engine.tunnel.automation.results)
    assert item in (await query(rig, "blueprint.list", actor=OWNER))["data"]["items"]
    config = {
        "alias": "Test blueprint", "description": "Preserve me",
        "use_blueprint": {"path": item["path"], "input": {"lamp": "light.hidden", "extra": [1, True]}},
    }
    assert (await query(rig, "blueprint.substitute", config=config))["error"] == "forbidden"
    preview = await query(rig, "blueprint.substitute", actor=OWNER, config=config)
    assert "default-pin" not in str(preview)
    assert preview["data"]["config"]["actions"][0]["data"]["brightness"] == 128
    assert "alarm_control_panel.alarm_disarm" in preview["data"]["sensitive"]
    validation = await query(rig, "validate", actor=OWNER, config=config)
    assert validation["data"]["sensitive"] == ["alarm_control_panel.alarm_disarm", "use_blueprint"]
    create = command(rig, config, target="new_" + "e" * 32, base_hash="0" * 64)
    assert (await edit(rig, create))["error"] == "confirmation_required"
    saved = (await edit(rig, approved(rig, create, "create")))["data"]
    assert saved["config"] == config | {"id": "e" * 32}
    assert saved["item"]["source"] == "blueprint" and saved["item"]["editable"]
    target = saved["item"]["id"]
    member_detail = (await query(rig, "automation.get", id=target))["data"]
    assert not member_detail["item"]["editable"]
    assert member_detail["config"]["use_blueprint"]["input"] == "[redacted]"
    changed = saved["config"]
    changed["use_blueprint"]["input"]["level"] = 99
    update = command(rig, changed, target=target, base_hash=saved["hash"])
    updated = (await edit(rig, approved(rig, update, "update")))["data"]
    assert updated["config"] == changed
    assert "use_blueprint" in (tmp_path / "automations.yaml").read_text()
    assert "alarm_disarm" not in (tmp_path / "automations.yaml").read_text()
    run = command(rig, op="automation.run", target=target, base_hash=updated["hash"])
    assert (await edit(rig, run))["error"] == "confirmation_required"
    assert (await edit(rig, approved(rig, run, "run")))["data"]["hash"] == updated["hash"]
    changed["use_blueprint"]["input"]["entry"] = "private-pin"
    secret = command(rig, changed, target=target, base_hash=updated["hash"])
    protected = await edit(rig, approved(rig, secret, "secret"))
    assert protected["data"]["config"]["use_blueprint"]["input"]["entry"] == "[redacted]"
    assert "private-pin" not in str(await query(rig, "automation.get", actor=OWNER, id=target))
    assert "private-pin" not in str(protected)
    assert "private-pin" in (tmp_path / "automations.yaml").read_text()
