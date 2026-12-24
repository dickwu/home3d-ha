"""LAN server: TLS, login, the offline rule, state filtering. Switched off in the released plugin."""

from __future__ import annotations

import asyncio
import ssl
import time

import aiohttp
import pytest
from app_sim import PinMismatch, Refused, lan_tls_context, new_key

from .conftest import DAY, GUEST, OWNER, PANEL, RESIDENT, member, members

pytestmark = pytest.mark.usefixtures("phase2")


async def refused(coro, code: str) -> None:
    with pytest.raises(Refused) as err:
        await coro
    assert err.value.code == code


async def test_login_tls13_and_filtered_snapshot(start) -> None:
    rig = await start()
    conn = await rig.lan()
    assert conn.tls_version == "TLSv1.3"
    assert conn.hello == {
        "type": "hello", "home_id": "home_a", "member_id": OWNER, "offline_grace": False,
    }
    states = {s["entity_id"]: s for s in (await conn.subscribe())["states"]}
    assert "light.kitchen" in states
    # not in the table / no unique_id / location / button
    assert not states.keys() & {
        "light.hidden", "light.no_unique_id", "person.someone", "button.homelink",
    }
    # access_token is dropped although the policy lists it; "effect" because it does not
    assert states["light.kitchen"]["attributes"] == {"brightness": 10}


async def test_changes_are_merged(start) -> None:
    rig = await start()
    conn = await rig.lan()
    await conn.subscribe(["light.kitchen"])
    for value in range(200):
        rig.hass.states.async_set("light.kitchen", "on", {"brightness": value})
        rig.hass.states.async_set("sensor.power", str(value))
    last = {}
    frames = 0
    while last.get("brightness") != 199:
        msg = await conn.wait("entities.changed")
        frames += 1
        assert [s["entity_id"] for s in msg["states"]] == ["light.kitchen"]
        last = msg["states"][0]["attributes"]
    assert frames <= 3


async def test_tls12_client_is_rejected(start) -> None:
    rig = await start()
    old = lan_tls_context()
    old.minimum_version = ssl.TLSVersion.TLSv1_2
    old.maximum_version = ssl.TLSVersion.TLSv1_2
    with pytest.raises(aiohttp.ClientConnectorError):
        await rig.lan(tls=old)


async def test_wrong_pin_is_rejected_by_the_client(start) -> None:
    rig = await start()
    rig.owner.spki_sha256 = "A" * 43
    with pytest.raises(PinMismatch):
        await rig.lan()


async def test_signature_for_another_certificate_is_rejected(start) -> None:
    """A relay with its own certificate cannot forward the login."""
    rig = await start()
    await refused(rig.lan(login_overrides={"spki_sha256": "A" * 43}), "bad_signature")


@pytest.mark.parametrize(
    ("override", "code"),
    [({"link_id": "link_other"}, "wrong_link"), ({"home_id": "home_b"}, "wrong_home")],
)
async def test_grant_for_another_home_or_link(start, override, code) -> None:
    rig = await start()
    await refused(rig.lan(grant=rig.grant(rig.owner, **override)), code)


async def test_grant_attacks(start) -> None:
    from cryptography.hazmat.primitives.asymmetric import ed25519

    rig = await start()
    forged = rig.grant(rig.owner, key=ed25519.Ed25519PrivateKey.generate())
    await refused(rig.lan(grant=forged), "bad_signature")
    good = rig.grant(rig.owner)
    other = rig.grant(rig.make_app(RESIDENT, "dev_x"))
    await refused(rig.lan(grant=good | {"b": other["b"]}), "bad_signature")  # tampered body
    await refused(rig.lan(grant=good | {"k": "nope"}), "bad_key")
    # a policy envelope is validly signed but is not a grant
    await refused(rig.lan(grant=rig.backend.policy(9, {})), "bad_signature")
    await refused(rig.lan(sign_with=new_key()), "bad_signature")  # stolen grant, no deviceKey
    await refused(rig.lan(login_overrides={"nonce": "A" * 43}), "bad_signature")  # replayed login
    await refused(rig.lan(rig.make_app("mem_unknown", "dev_u")), "not_member")


async def test_expired_grant_is_rejected_while_online(start) -> None:
    rig = await start()
    for member_id in (OWNER, RESIDENT, PANEL, GUEST):
        app = rig.make_app(member_id, f"dev_{member_id}")
        kind = {PANEL: "panel", GUEST: "guest"}.get(member_id, "resident")
        await refused(rig.lan(app, grant=rig.grant(app, kind=kind, age=30 * 3600)), "expired")


async def test_expired_grant_offline_rule(start) -> None:
    """The backend has been down for 30 h."""
    rig = await start(offline_for=30 * 3600)
    for member_id, kind in ((RESIDENT, "resident"), (PANEL, "panel")):
        app = rig.make_app(member_id, f"dev_{member_id}")
        conn = await rig.lan(app, grant=rig.grant(app, kind=kind, age=30 * 3600))
        assert conn.hello["offline_grace"] is True
        assert (await conn.submit("light.kitchen", "turn_on"))["status"] == "done"
        # but nobody opens a lock after 24 h
        expected = "offline_limit" if kind == "resident" else "forbidden"
        assert (await conn.submit("lock.front", "unlock"))["code"] == expected

    guest = rig.make_app(GUEST, "dev_guest")
    await refused(rig.lan(guest, grant=rig.grant(guest, kind="guest", age=30 * 3600)), "expired")
    # A guest cannot pass as a resident: the plugin's own table has the last word
    await refused(rig.lan(guest, grant=rig.grant(guest, kind="resident", age=30 * 3600)), "expired")
    # A guest with a grant that is still valid keeps ordinary control
    assert (await rig.lan(guest, grant=rig.grant(guest, kind="guest"))).hello["offline_grace"] is False
    # Expired AND badly signed / revoked / unknown stays refused offline
    owner_old = rig.grant(rig.owner, age=30 * 3600)
    await refused(rig.lan(grant=owner_old | {"s": rig.grant(rig.owner)["s"]}), "bad_signature")
    await refused(rig.lan(rig.make_app("mem_gone", "dev_gone"),
                          grant=rig.grant(rig.make_app("mem_gone", "dev_gone"), age=30 * 3600)),
                  "not_member")


async def test_offline_revocation_list_is_carried_by_the_app(start) -> None:
    """Another app delivers the signed list while the plugin is cut off."""
    rig = await start(offline_for=3600)
    lost = rig.make_app(RESIDENT, "dev_lost")
    victim = await rig.lan(lost)
    await rig.lan(revocations=rig.backend.revocations(3, ["dev_lost"], []))
    with pytest.raises((Refused, ConnectionError)) as err:
        await victim.wait("never", timeout=2)
    assert isinstance(err.value, Refused) and err.value.code == "revoked"
    await refused(rig.lan(lost), "revoked")
    # An older list cannot bring the device back
    await rig.lan(revocations=rig.backend.revocations(1, [], []))
    await refused(rig.lan(lost, grant=rig.grant(lost, age=30 * 3600)), "revoked")


async def test_more_than_seven_days_offline_stops_everything(start) -> None:
    rig = await start(offline_for=7 * DAY + 60)
    await refused(rig.lan(grant=rig.grant(rig.owner, age=8 * DAY)), "offline_limit")
    await refused(rig.lan(), "offline_limit")


async def test_membership_expiry_applies_offline(start) -> None:
    gone = member("adult", "resident", expires_at=int(time.time()) - 5)
    rig = await start(offline_for=3600, policy_members=members(mem_res=gone))
    await refused(rig.lan(rig.make_app(RESIDENT, "dev_r")), "expired")


async def test_offline_grace_ends_when_the_backend_is_back(start) -> None:
    rig = await start(offline_for=2 * 3600)
    conn = await rig.lan(grant=rig.grant(rig.owner, age=30 * 3600))
    rig.backend.refuse = False
    with pytest.raises(Refused, match="expired"):
        await conn.wait("never", timeout=5)


async def test_prelogin_timeout_and_connection_limit(start) -> None:
    rig = await start()
    began = time.monotonic()
    raw = [await asyncio.open_connection("127.0.0.1", rig.port) for _ in range(16)]
    # 16 silent sockets fill the pre-login slots, so the next one is dropped at once
    reader, _ = await asyncio.open_connection("127.0.0.1", rig.port)
    assert await asyncio.wait_for(reader.read(), 2) == b""
    # A client that completes TLS and WebSocket but never logs in is dropped too
    for reader, _ in raw:
        assert await asyncio.wait_for(reader.read(), 8) == b""
    assert 4 < time.monotonic() - began < 8
    ws = await rig.http.ws_connect(f"wss://127.0.0.1:{rig.port}/lan", ssl=lan_tls_context())
    assert (await ws.receive_json())["type"] == "lan.challenge"
    began = time.monotonic()
    message = await ws.receive(timeout=8)
    assert message.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR)
    assert 4 < time.monotonic() - began < 7
    await ws.close()
    for _, writer in raw:
        writer.close()
    assert (await rig.lan()).hello  # service is still fine


async def test_flood_is_cut_off_and_ha_survives(start) -> None:
    rig = await start()
    conn = await rig.lan()
    with pytest.raises((Refused, ConnectionError)):
        for number in range(500):
            await conn.send({"type": "ping", "t": number})
        await conn.wait("never", timeout=5)
    assert (await rig.lan()).hello


async def test_garbage_does_not_kill_the_session(start) -> None:
    rig = await start()
    conn = await rig.lan()
    for raw in ("[]", "{", '{"type": 1}', '{"type":"nope"}', '{"type":"subscribe","entities":[1]}'):
        await conn.ws.send_str(raw)
        assert (await conn.recv())["code"] == "bad_request"
    await conn.send({"type": "ping", "t": 1})
    assert await conn.wait("pong") == {"type": "pong", "t": 1}


async def test_policy_change_resends_snapshot_and_removed_member_is_closed(start) -> None:
    rig = await start()
    conn = await rig.lan(rig.make_app(RESIDENT, "dev_r"))
    assert len((await conn.subscribe())["states"]) > 1
    smaller = member("adult", "resident", {"light.kitchen": {"level": "view", "attrs": []}})
    await rig.backend.send({"type": "policy.push", "policy": rig.backend.policy(6, members(mem_res=smaller))})
    assert [s["entity_id"] for s in (await conn.wait("snapshot"))["states"]] == ["light.kitchen"]
    assert (await conn.submit("light.kitchen", "turn_on"))["code"] == "forbidden"
    left = members()
    del left[RESIDENT]
    await rig.backend.send({"type": "policy.push", "policy": rig.backend.policy(7, left)})
    with pytest.raises(Refused, match="not_member"):
        await conn.wait("never", timeout=3)
