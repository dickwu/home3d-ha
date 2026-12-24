"""The backend signing key: only with a root certificate, never on first use."""

from __future__ import annotations

import asyncio
import json
import time

import pytest
from app_sim import signing
from cryptography.hazmat.primitives.asymmetric import ed25519
from mock_backend import MockBackend, public

from custom_components.home3d.signing import SignatureError
from custom_components.home3d.trust import BackendKey, BackendTrust, load_roots

from .conftest import DAY, members, reload

NOW = int(time.time())
new_key = ed25519.Ed25519PrivateKey.generate


@pytest.fixture
def server() -> MockBackend:
    return MockBackend()


def refusal(call, *args) -> str:
    with pytest.raises(SignatureError) as err:
        call(*args)
    return err.value.code


@pytest.mark.parametrize(
    ("over", "code"),
    [
        ({"root": new_key()}, "bad_signature"),  # not a root this build knows
        ({"root_kid": "root-other"}, "bad_key"),
        ({"root_kid": "root-offline"}, "bad_signature"),  # signed by the other root
        ({"not_after": NOW - 1}, "expired"),
        ({"not_before": NOW + 60}, "expired"),
        ({"seq": "1"}, "bad_request"),
        ({"seq": -1}, "bad_request"),
        ({"not_after": None}, "bad_request"),
        ({"pubkey": "AAAA"}, "bad_key"),
        ({"pubkey": None}, "bad_request"),
        ({"kid": ""}, "bad_request"),
    ],
    ids=str,
)
def test_certificate_refused(server, over, code) -> None:
    certificate = server.certify(1, **over) if "seq" not in over else server.certify(over["seq"])
    if over.get("kid") == "":
        body = json.loads(signing.unb64u(certificate["b"]))
        certificate = signing.seal(
            signing.DOMAIN_BACKEND_KEY, "root-online", server.root, body | {"kid": ""}
        )
    assert refusal(BackendKey.verify, server.roots, certificate, NOW) == code


def test_not_a_certificate(server) -> None:
    for env in (None, {}, "x", server.revocations(1, [], []), server.certify(1) | {"d": "home3d.policy.v1"}):
        assert refusal(BackendKey.verify, server.roots, env, NOW) in ("bad_request", "bad_signature")
    assert refusal(BackendKey.verify, {}, server.certify(1), NOW) == "bad_key"


def test_sequence_only_goes_up(server) -> None:
    trust, other = BackendTrust(server.roots), new_key()
    assert trust.keys(NOW) == {}
    assert trust.accept(server.certify(5), NOW) is False  # the first one is not a change
    assert trust.keys(NOW) == {"backend-1": public(server.key)}
    assert refusal(trust.accept, server.certify(4, key=other), NOW) == "stale_epoch"
    assert refusal(trust.accept, server.certify(5, key=other), NOW) == "stale_epoch"
    assert trust.accept(server.certify(5, not_after=NOW + 5), NOW) is False  # renewed certificate
    assert trust.keys(NOW + 5) == {}  # over, and nothing takes its place
    assert trust.accept(server.certify(6, key=other, kid="backend-2"), NOW) is True
    assert trust.keys(NOW) == {"backend-2": public(other)}

    restarted = BackendTrust(server.roots)
    restarted.accept(server.certify(1), NOW)  # from the time of pairing
    restarted.load(trust.as_dict(), NOW)
    assert restarted.keys(NOW) == trust.keys(NOW)
    without_root = BackendTrust({"root-offline": server.roots["root-offline"]})
    assert refusal(without_root.load, trust.as_dict(), NOW) == "bad_key"
    assert without_root.keys(NOW) == {}
    assert refusal(without_root.accept, server.certify(5), NOW) == "bad_key"


def test_stored_sequence_outlives_an_expired_certificate(server) -> None:
    trust = BackendTrust(server.roots)
    trust.accept(server.certify(1), NOW)
    saved = {"seq": 7, "certificate": server.certify(7, not_after=NOW - 1)}
    assert refusal(trust.load, saved, NOW) == "expired"
    assert trust.keys(NOW) == {}  # the older key from pairing does not come back
    assert refusal(trust.accept, server.certify(6), NOW) == "stale_epoch"


def test_repository_ships_no_roots() -> None:
    assert load_roots() == {}


def test_broken_root_file(tmp_path) -> None:
    path = tmp_path / "roots.json"
    path.write_text('{"roots": {"root-online": "AAAA"}}')
    assert refusal(load_roots, path) == "bad_key"


# --- over the tunnel ----------------------------------------------------------------


async def push_policy(rig, epoch: int, table: dict) -> int:
    await rig.backend.send({"type": "policy.push", "policy": rig.backend.policy(epoch, table)})
    return (await rig.backend.wait("policy.applied"))["policy_epoch"]


async def push_key(rig, certificate) -> None:
    await rig.backend.send({"type": "trust.push", "backend_key": certificate})


async def test_unknown_kid_and_uncertified_key(start) -> None:
    rig = await start(epoch=5)
    rig.backend.kid = "backend-2"
    assert await push_policy(rig, 6, members()) == 5
    await push_key(rig, rig.backend.certify(2, root=new_key()))
    assert await push_policy(rig, 6, members()) == 5
    await push_key(rig, rig.backend.certify(0))
    assert await push_policy(rig, 6, members()) == 5
    await push_key(rig, rig.backend.certify(2))
    assert await push_policy(rig, 6, members()) == 6


async def test_new_key_replaces_the_old_one_for_good(start) -> None:
    """Also the way out after a leak: what the old key signed no longer blocks the new baseline."""
    rig = await start(epoch=900)
    backend, old = rig.backend, rig.backend.key
    await backend.send({"type": "revocations.push", "revocations": backend.revocations(9, ["dev_ok"], [])})
    backend.key, backend.kid = new_key(), "backend-2"
    backend.certificate = backend.certify(2)
    await push_key(rig, backend.certificate)
    await asyncio.sleep(0.1)
    store = rig.engine.store
    assert store.policy_epoch == 900 and store.revoked_devices == {"dev_ok"}  # in force until replaced
    new, backend.key, backend.kid = backend.key, old, "backend-1"
    assert await push_policy(rig, 901, {}) == 900  # the old key is over
    backend.key, backend.kid = new, "backend-2"
    await backend.send({"type": "revocations.push", "revocations": backend.revocations(1, ["dev_x"], [])})
    assert await push_policy(rig, 3, members()) == 3
    assert store.revoked_devices == {"dev_x"}
    assert await push_policy(rig, 2, members()) == 3  # from here on only upwards again
    await backend.send({"type": "revocations.push", "revocations": backend.revocations(2, [], [])})
    await asyncio.sleep(0.1)
    assert store.revoked_devices == {"dev_x"}

    backend.on_connect = []
    backend.certificate = backend.certify(1, key=old, kid="backend-1")  # an old copy is played back
    await reload(rig)
    await backend.wait("health")
    assert list(rig.engine.store.backend_keys) == ["backend-2"]
    assert rig.engine.store.policy_epoch == 3


async def test_expired_key_stops_everything_signed(start) -> None:
    rig = await start(epoch=5)
    await push_key(rig, rig.backend.certify(1, not_after=int(time.time()) + 2))
    assert await push_policy(rig, 6, members()) == 6
    await asyncio.sleep(2.1)
    assert await push_policy(rig, 7, members()) == 6
    await push_key(rig, rig.backend.certify(2, not_after=int(time.time()) + DAY))
    assert await push_policy(rig, 7, members()) == 7


async def test_unsigned_ack_is_no_contact(start, monkeypatch) -> None:
    monkeypatch.setattr("custom_components.home3d.tunnel.HEARTBEAT_INTERVAL", 0.1)
    rig = await start(offline_for=3600)
    before = rig.engine.store.last_contact
    rig.backend.ack_mode, rig.backend.refuse = "unsigned", False
    for _ in range(3):
        await rig.backend.wait("health")
    assert rig.engine.store.last_contact == before
    rig.backend.ack_mode = "good"
    for _ in range(3):
        await rig.backend.wait("health")
    assert rig.engine.store.last_contact > before
