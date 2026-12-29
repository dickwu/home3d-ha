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
    assert (await query(rig, "blueprint.list"))["error"] == "unsupported_ha"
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
    ({"actor": "admin"}, "unsupported_ha"),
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
    assert await submit(rig, signed) == "unsupported_ha"
    assert await submit(rig, signed) == "unsupported_ha"
    assert await submit(rig, signed | {"target": "changed"}) == "replayed"
    assert await submit(rig, approved(rig, command(rig, op="scene.run"))) == "replayed"
    await reload(rig)
    await rig.backend.wait("policy.applied")
    signed["tunnel_epoch"] = rig.backend.epoch
    assert await submit(rig, signed | {"target": "changed"}) == "replayed"
    assert await submit(rig, signed) == "unsupported_ha"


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
    assert await submit(rig, body) == "unsupported_ha"
    assert await submit(rig, body) == "unsupported_ha"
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
