"""Outbound tunnel against a mock backend on a real socket."""

from __future__ import annotations

import asyncio
import time

import pytest
from homeassistant.helpers import entity_registry as er

from custom_components.home3d import const
from custom_components.home3d.const import VERSION

from .conftest import DOMAIN, OWNER, member, members, quiet, reload


async def watch(rig, *entities: str, **over) -> None:
    await rig.backend.send({"type": "watch.set", "watch": rig.backend.watch(list(entities), **over)})


async def test_login(start) -> None:
    rig = await start()
    assert rig.backend.user_agents == [f"Home3D-Plugin/{VERSION}"]
    assert rig.backend.proofs[0]["version"] == VERSION


async def test_no_state_leaves_without_a_watch(start) -> None:
    rig = await start()
    rig.hass.states.async_set("light.kitchen", "on")
    await quiet(rig.backend, "state.batch")
    await watch(rig, "light.kitchen", "person.someone")
    first = await rig.backend.wait("state.batch")
    assert [(s["entity_id"], s["state"]) for s in first["states"]] == [("light.kitchen", "on")]
    rig.hass.states.async_set("light.kitchen", "off", {"access_token": "SECRET"})
    rig.hass.states.async_set("sensor.power", "99")
    (row,) = (await rig.backend.wait("state.batch"))["states"]
    assert (row["entity_id"], row["state"], row["attributes"]) == ("light.kitchen", "off", {})
    await watch(rig)
    await asyncio.sleep(0.1)
    rig.hass.states.async_set("light.kitchen", "on")
    await quiet(rig.backend, "state.batch")


async def test_only_what_the_policy_allows_leaves_the_home(start) -> None:
    """The table is the last word, even when the backend watches more than it granted."""
    rig = await start()
    rig.hass.states.async_set("light.kitchen", "on", {"brightness": 7, "effect": "x", "code": "1234"})
    await asyncio.sleep(0.2)
    await watch(rig, "light.kitchen", "light.hidden")
    (row,) = (await rig.backend.wait("state.batch"))["states"]
    assert (row["entity_id"], row["attributes"]) == ("light.kitchen", {"brightness": 7})
    await quiet(rig.backend, "state.batch")
    # Granting it later sends the current value without another watch
    table = members()
    table[OWNER]["entities"]["light.hidden"] = {"level": "view", "attrs": ["effect"]}
    await rig.backend.send({"type": "policy.push", "policy": rig.backend.policy(6, table)})
    states = {s["entity_id"]: s for s in (await rig.backend.wait("state.batch"))["states"]}
    assert states["light.hidden"]["state"] == "off"


async def test_watched_entity_without_a_state_is_answered_with_null(start) -> None:
    rig = await start()
    rig.hass.states.async_remove("light.kitchen")
    await watch(rig, "light.kitchen")
    (row,) = (await rig.backend.wait("state.batch"))["states"]
    assert (row["entity_id"], row["state"], row["attributes"]) == ("light.kitchen", None, {})


async def test_stale_or_foreign_policy(start) -> None:
    rig = await start(epoch=5)
    smaller = members()
    del smaller[OWNER]

    async def push(policy) -> int:
        await rig.backend.send({"type": "policy.push", "policy": policy})
        return (await rig.backend.wait("policy.applied"))["policy_epoch"]

    assert await push(rig.backend.policy(4, smaller)) == 5
    assert await push(rig.backend.policy(5, smaller)) == 5  # same epoch, other content
    for foreign in ({"home_id": "home_b"}, {"link_id": "link_other"}):
        assert await push(rig.backend.policy(9, smaller, **foreign)) == 5
    no_limit = members()
    del no_limit[OWNER]["history_from"]  # must not be read as "no limit"
    assert await push(rig.backend.policy(9, no_limit)) == 5
    assert OWNER in rig.engine.store.policy["members"]
    assert await push(rig.backend.policy(6, smaller)) == 6


async def test_first_policy_refused_reports_zero(start) -> None:
    rig = await start()
    rig.engine.store.policy = None
    await rig.backend.send(
        {"type": "policy.push", "policy": rig.backend.policy(9, members(), link_id="link_other")}
    )
    assert (await rig.backend.wait("policy.applied"))["policy_epoch"] == 0


async def test_remote_access_switch(hass, start) -> None:
    rig = await start()
    switch = er.async_get(hass).async_get_entity_id("switch", DOMAIN, f"{rig.backend.link_id}_remote_access")
    assert hass.states.get(switch).state == "on"
    await watch(rig, "light.kitchen")
    await rig.backend.wait("state.batch")
    await rig.engine.async_set_remote_access(False)
    await asyncio.sleep(0.05)
    hass.states.async_set("light.kitchen", "on")
    hass.states.async_set("lock.front", "unlocked")
    await watch(rig, "light.kitchen")
    await quiet(rig.backend, "state.batch")
    await quiet(rig.backend, "event.batch", 0.1)
    await rig.backend.send(
        {"type": "history.query", "request_id": "h1", "member_id": OWNER, "entity_ids": ["light.kitchen"],
         "start": 1, "end": 2, "max_points": 5}
    )
    assert (await rig.backend.wait("error", request_id="h1"))["code"] == "forbidden"
    # the policy channel still works
    await rig.backend.send({"type": "policy.push", "policy": rig.backend.policy(8, members())})
    assert (await rig.backend.wait("policy.applied"))["policy_epoch"] == 8


async def test_backend_learns_about_the_switch(start) -> None:
    rig = await start()
    assert (await rig.backend.wait("health"))["remote_access"] is True
    await watch(rig, "light.kitchen")
    await rig.backend.wait("state.batch")
    # At once, not with the next heartbeat, and on the same connection
    await rig.engine.async_set_remote_access(False)
    assert (await rig.backend.wait("health", timeout=2))["remote_access"] is False
    rig.hass.states.async_set("light.kitchen", "on")
    await quiet(rig.backend, "state.batch")
    await rig.engine.async_set_remote_access(True)
    assert (await rig.backend.wait("health", timeout=2))["remote_access"] is True
    await watch(rig, "light.kitchen", resend=True)
    (row,) = (await rig.backend.wait("state.batch"))["states"]
    assert (row["entity_id"], row["state"]) == ("light.kitchen", "on")
    assert rig.backend.epoch == 1
    # Off and on in one go: the backend hears both, in this order
    await asyncio.gather(*(rig.engine.async_set_remote_access(on) for on in (False, True)))
    assert [(await rig.backend.wait("health"))["remote_access"] for _ in range(2)] == [False, True]


async def test_switch_is_reported_after_login(start) -> None:
    rig = await start()
    await rig.engine.async_set_remote_access(False)
    await rig.backend.wait("health", remote_access=False)
    rig.backend.remote_access.clear()
    await reload(rig)
    await rig.backend.wait("health", remote_access=False)
    assert set(rig.backend.remote_access) == {False}
    assert rig.engine.store.connected


async def test_large_policy_arrives(start) -> None:
    """5,000 entities for 5 members, which is more than the 4 MiB that were allowed before."""
    rig = await start()
    attrs = ["brightness", "color_temp_kelvin", "friendly_name", "supported_color_modes", "color_mode"]
    row = {"level": "control", "attrs": attrs}
    table = {f"light.some_room_with_a_long_name_{n}": row for n in range(5000)}
    policy = rig.backend.policy(6, {f"mem_{n}": member("adult", "resident", table) for n in range(5)})
    assert 4 * 1024 * 1024 < len(policy["b"]) < const.TUNNEL_MAX_MESSAGE_BYTES
    await rig.backend.send({"type": "policy.push", "policy": policy})
    assert (await rig.backend.wait("policy.applied", policy_epoch=6, timeout=20))["policy_epoch"] == 6
    assert rig.backend.epoch == 1


async def test_frame_over_the_limit_is_logged(start, monkeypatch, caplog) -> None:
    monkeypatch.setattr("custom_components.home3d.tunnel.TUNNEL_MAX_MESSAGE_BYTES", 64 * 1024)
    rig = await start()
    await rig.backend.send({"type": "no.such.type", "x": "A" * 70_000})
    await rig.backend.wait("policy.applied", timeout=5)  # logged in again
    assert "ended with an error" in caplog.text
    assert "AAAA" not in caplog.text


async def test_drain_reconnects_within_the_window(start) -> None:
    rig = await start()
    began = time.monotonic()
    await rig.backend.send({"type": "drain", "within_ms": 800})
    assert (await rig.backend.wait("policy.applied", timeout=5))["policy_epoch"] == 5
    assert time.monotonic() - began < 1.5
    assert rig.backend.epoch == 2


async def test_reconnects_after_an_abrupt_disconnect(start) -> None:
    rig = await start()
    rig.backend.refuse = True
    rig.backend.ws._req.transport.abort()
    await asyncio.sleep(0.5)
    assert rig.engine.store.connected is False
    rig.backend.refuse = False
    await rig.backend.wait("policy.applied")
    assert rig.engine.store.connected is True


async def test_unexpected_error_does_not_end_the_tunnel(start, monkeypatch, caplog) -> None:
    rig = await start()

    def broken(_env) -> None:
        raise RuntimeError("surprise")

    monkeypatch.setattr(rig.engine, "apply_revocations", broken)
    await rig.backend.send(
        {"type": "revocations.push", "revocations": rig.backend.revocations(1, [], [])}
    )
    await rig.backend.wait("policy.applied", timeout=5)  # logged in again
    assert "Unexpected tunnel error" in caplog.text


async def test_heartbeat(start, monkeypatch) -> None:
    monkeypatch.setattr("custom_components.home3d.tunnel.HEARTBEAT_INTERVAL", 0.2)
    rig = await start()
    first = await rig.backend.wait("health")
    second = await rig.backend.wait("health")
    assert first["nonce"] != second["nonce"]
    assert abs(first["t"] - time.time()) < 5


async def test_silent_backend_triggers_reconnect(start, monkeypatch) -> None:
    monkeypatch.setattr("custom_components.home3d.tunnel.TUNNEL_IDLE_TIMEOUT", 0.5)
    rig = await start()
    await rig.backend.wait("policy.applied", timeout=5)  # second connection
    assert rig.backend.epoch >= 2


async def test_policy_and_revocations_survive_a_restart(start) -> None:
    rig = await start()
    await rig.backend.send(
        {"type": "revocations.push", "revocations": rig.backend.revocations(1, ["dev_r"], [])}
    )
    await asyncio.sleep(0.1)
    rig.backend.on_connect = []
    await reload(rig)
    assert rig.engine.store.policy_epoch == 5
    assert rig.engine.store.revoked_devices == {"dev_r"}
    assert "light.kitchen" in rig.engine.store.shared


# --- anti-clone token ---------------------------------------------------------------


async def next_login(rig, count: int) -> dict:
    async with asyncio.timeout(5):
        while len(rig.backend.proofs) < count:
            await asyncio.sleep(0.02)
    return rig.backend.proofs[count - 1]


async def test_token_rotates_with_every_login(start) -> None:
    rig = await start()
    backend = rig.backend
    await backend.wait("link.token_stored")
    first = backend.token
    assert backend.proofs[0]["token"] is None and first
    assert (await rig.engine._link_file.async_load())["token"] == first
    await backend.ws.close()
    assert (await next_login(rig, 2))["token"] == first
    await backend.wait("link.token_stored")
    second = backend.token
    assert second != first
    await reload(rig)
    assert (await next_login(rig, 3))["token"] == second
    assert not backend.frozen


async def test_token_is_on_disk_before_it_is_confirmed(start, monkeypatch) -> None:
    """A crash between storing and confirming must not freeze the link."""
    rig = await start()
    backend, file = rig.backend, rig.engine._link_file
    await backend.wait("link.token_stored")
    old, seen = backend.token, []
    write = file._write

    def slow_write(data) -> None:
        time.sleep(0.2)
        seen.append((data["token"], [m["type"] for m in backend.inbox if m["type"] == "link.token_stored"]))
        write(data)

    monkeypatch.setattr(file, "_write", slow_write)
    backend.lose_token_stored = True
    await backend.ws.close()
    await next_login(rig, 3)
    assert backend.proofs[1]["token"] == old
    assert backend.proofs[2]["token"] not in (None, old)  # what was stored but never confirmed
    assert all(confirmed == [] for _, confirmed in seen)
    backend.lose_token_stored = False
    await backend.wait("link.token_stored", timeout=5)
    assert not backend.frozen


async def test_token_that_can_not_be_saved_is_not_confirmed(start, monkeypatch) -> None:
    from homeassistant.util.file import WriteError

    rig = await start()
    backend, file = rig.backend, rig.engine._link_file
    await backend.wait("link.token_stored")
    old, write = backend.token, file._write

    def full(_data) -> None:
        raise WriteError("disk full")

    monkeypatch.setattr(file, "_write", full)
    await backend.ws.close()
    await next_login(rig, 3)
    assert {p["token"] for p in backend.proofs[1:]} == {old}
    await quiet(backend, "link.token_stored")
    monkeypatch.setattr(file, "_write", write)
    await backend.wait("link.token_stored", timeout=5)
    assert not backend.frozen


@pytest.mark.parametrize("restored", ["AAAA", None], ids=["old-token", "no-token"])
async def test_restored_backup_freezes_until_the_owner_confirms(hass, start, monkeypatch, restored) -> None:
    from homeassistant.helpers import issue_registry as ir

    monkeypatch.setattr("custom_components.home3d.tunnel.FROZEN_RETRY", 0.3)
    rig = await start()
    backend = rig.backend
    await backend.wait("link.token_stored")

    def issue():
        return ir.async_get(hass).async_get_issue(DOMAIN, f"link_frozen_{rig.entry.entry_id}")

    rig.engine.token = restored
    await backend.ws.close()
    await asyncio.sleep(0.5)
    assert backend.frozen and not rig.engine.store.connected
    assert issue().translation_key == "link_frozen" and not issue().is_fixable
    before = len(backend.proofs)
    await asyncio.sleep(0.9)
    assert 2 <= len(backend.proofs) - before <= 4  # keeps asking at the slow pace
    backend.unfreeze()
    await backend.wait("link.token_stored", timeout=5)
    await asyncio.sleep(0.05)
    assert issue() is None and rig.engine.store.connected


async def test_a_pairing_that_was_replaced_is_reported(hass, start, monkeypatch) -> None:
    from homeassistant.helpers import issue_registry as ir

    monkeypatch.setattr("custom_components.home3d.tunnel.FROZEN_RETRY", 0.2)
    rig = await start()
    await rig.backend.wait("link.token_stored")

    def issue():
        return ir.async_get(hass).async_get_issue(DOMAIN, f"wrong_link_{rig.entry.entry_id}")

    known, rig.backend.link_id = rig.backend.link_id, "link_newer"
    await rig.backend.ws.close()
    await asyncio.sleep(0.5)
    assert issue().translation_key == "wrong_link" and not rig.engine.store.connected
    rig.backend.link_id = known
    await rig.backend.wait("link.token_stored", timeout=5)
    await asyncio.sleep(0.05)
    assert issue() is None


@pytest.mark.parametrize("how", ["error-frame", "close-reason"])
async def test_link_frozen_while_connected(hass, start, monkeypatch, how) -> None:
    from homeassistant.helpers import issue_registry as ir

    monkeypatch.setattr("custom_components.home3d.tunnel.FROZEN_RETRY", 30)
    rig = await start()
    if how == "error-frame":
        await rig.backend.send({"type": "error", "code": "link_frozen"})
    else:
        await rig.backend.ws.close(code=4000, message=b"link_frozen")
    await asyncio.sleep(0.3)
    assert len(rig.backend.proofs) == 1 and not rig.engine.store.connected
    assert ir.async_get(hass).async_get_issue(DOMAIN, f"link_frozen_{rig.entry.entry_id}")


@pytest.mark.parametrize(("domain", "active"), [("fan", "on"), ("media_player", "playing")])
async def test_identify_domains_send_only_watched_state(hass, start, domain, active) -> None:
    entry = er.async_get(hass).async_get_or_create(domain, "test", "room", suggested_object_id="room")
    entity_id = entry.entity_id
    attrs = {"media_title": "Private", "percentage": 50, "entity_picture": "/art"}
    hass.states.async_set(entity_id, "off", attrs)
    policy = members()
    policy[OWNER]["entities"][entity_id] = {"level": "view", "attrs": list(attrs)}
    rig = await start(policy_members=policy)
    registry = await rig.backend.wait("registry.sync")
    assert entity_id in {e["entity_id"] for e in registry["entities"]}
    await quiet(rig.backend, "state.batch")
    await watch(rig, entity_id)
    (before,) = (await rig.backend.wait("state.batch"))["states"]
    assert before["state"] == "off" and before["attributes"] == {}
    hass.states.async_set(entity_id, active, attrs)
    (after,) = (await rig.backend.wait("state.batch"))["states"]
    assert after["state"] == active and after["attributes"] == {}
