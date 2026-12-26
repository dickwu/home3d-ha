"""The plugin against the files in contract/, and what this release must not do."""

from __future__ import annotations

import json
import re
import socket
import subprocess
import sys
import time
from typing import Any

import pytest
from homeassistant.helpers import issue_registry as ir
from mock_backend import MockBackend, frame_validator

from custom_components.home3d import const
from custom_components.home3d.policy import LEVELS, PolicyStore, TrustedClock
from custom_components.home3d.signing import SignatureError, approval_key_fingerprint
from custom_components.home3d.trust import BackendTrust

from .conftest import DOMAIN, OWNER, ROOT, member, members, quiet

CONTRACT = ROOT / "contract"
COMPONENT = ROOT / "custom_components/home3d"
FRAMES = json.loads((CONTRACT / "fixtures/frames.json").read_text())
CASES = json.loads((CONTRACT / "vectors/permissions.json").read_text())["cases"]
FINGERPRINTS = json.loads((CONTRACT / "vectors/fingerprints.json").read_text())["cases"]
LANGUAGES = ("translations/en.json", "translations/zh-Hans.json")


# --- permissions --------------------------------------------------------------------


@pytest.fixture(scope="module")
def server() -> MockBackend:
    backend = MockBackend()
    backend.link_id = "link_1"
    return backend


def test_there_are_permission_cases() -> None:
    assert len(CASES) > 100 and any(case["expect"]["entities"] for case in CASES)


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_policy_lookups_agree_with_the_permission_vectors(server, case) -> None:
    now, expected = int(time.time()), case["expect"]["entities"]
    table = {entity_id: {"level": level, "attrs": ["brightness"]} for entity_id, level in expected.items()}
    who = case["member"]
    trust = BackendTrust(server.roots)
    trust.accept(server.certificate, now)
    store = PolicyStore(server.home_id, server.link_id, trust, TrustedClock(), now)
    wire_kind = (
        "panel"
        if who["kind"] == "panel" or who["role"] == "panel"
        else ("guest" if who["role"] == "guest" else "resident")
    )
    assert store.apply_policy(server.policy(1, {"mem_1": member(who["role"], wire_kind, table)}))

    known = case["home"]["entities"].keys() | expected.keys()
    levels = {e: store.level("mem_1", e) for e in known}
    assert {e: level for e, level in levels.items() if level} == {e: LEVELS[v] for e, v in expected.items()}
    assert store.visible("mem_1").keys() == store.shared.keys() == expected.keys()
    assert store.visible("mem_other") == {}
    for entity_id in known - expected.keys():  # one hidden entity refuses the whole request
        with pytest.raises(SignatureError, match="not_visible"):
            store.history_from("mem_1", [*expected, entity_id])
    assert store.history_from("mem_1", list(expected)) == 0


# --- frames -------------------------------------------------------------------------


@pytest.mark.parametrize("frame", FRAMES["tunnel_in"], ids=lambda frame: frame["type"])
async def test_every_backend_frame_is_handled(hass, start, caplog, frame) -> None:
    """Accepted or refused with a code. The fixtures carry placeholder signatures and unknown members."""
    rig = await start()
    await rig.backend.wait("registry.sync")
    frame = frame | ({"within_ms": 0} if frame["type"] == "drain" else {})
    await rig.backend.send(frame)
    issue = f"link_frozen_{rig.entry.entry_id}"
    if frame["type"] == "error":
        await rig.backend.wait("link.token_stored")  # of the first login
        while ir.async_get(hass).async_get_issue(DOMAIN, issue) is None:
            await hass.async_block_till_done()
            await quiet(rig.backend, "link.token_stored", 0.05)  # no new login while frozen
        return
    if frame["type"] == "drain":
        await rig.backend.wait("registry.sync")  # the new connection
    if frame["type"] == "history.query":
        reply = await rig.backend.wait("error")
        assert (reply["code"], reply["request_id"]) == ("not_visible", "h1")
    if frame["type"] == "policy.push":
        assert (await rig.backend.wait("policy.applied"))["policy_epoch"] == 5
    logins = len(rig.backend.proofs)
    await rig.backend.send({"type": "policy.push", "policy": rig.backend.policy(6, members())})
    assert (await rig.backend.wait("policy.applied", policy_epoch=6))["policy_epoch"] == 6
    assert len(rig.backend.proofs) == logins  # still the same connection
    assert OWNER in rig.engine.store.policy["members"] and rig.engine.store.revoked_devices == set()
    assert ir.async_get(hass).async_get_issue(DOMAIN, issue) is None
    assert "Traceback" not in caplog.text


@pytest.mark.parametrize("direction", ["tunnel_in", "tunnel_out"])
def test_the_validator_used_by_the_mock_works(direction) -> None:
    validator = frame_validator(direction)
    for frame in FRAMES[direction]:
        assert validator.is_valid(frame), frame["type"]
        assert not validator.is_valid(frame | {"type": "no.such.type"})


# --- what this release leaves out ------------------------------------------------------


async def test_released_plugin_does_not_listen(hass, monkeypatch, start) -> None:
    assert (const.ENABLE_CONTROL, const.ENABLE_LAN) == (False, False)
    bound: list[Any] = []

    class Watched(socket.socket):
        def bind(self, address: Any) -> None:
            bound.append(address)
            super().bind(address)

        def listen(self, *args: int) -> None:
            bound.append("listen")
            super().listen(*args)

    monkeypatch.setattr(socket, "socket", Watched)
    socket.socket().bind(("127.0.0.1", 0))
    assert bound == [("127.0.0.1", 0)]  # the check itself works
    bound.clear()
    rig = await start()  # with lan_host, lan_port and advertise in its settings
    await rig.backend.wait("registry.sync")
    assert bound == [] and rig.engine.lan is None
    assert "zeroconf" not in hass.config.components


def test_released_plugin_does_not_load_the_lan_code() -> None:
    script = (
        "import homeassistant, sys; import custom_components.home3d, custom_components.home3d.config_flow; "
        "print(sorted(m for m in sys.modules if m.startswith('custom_components.home3d.')))"
    )
    done = subprocess.run([sys.executable, "-c", script], cwd=ROOT, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert "home3d.tunnel" in done.stdout
    assert "bonjour" not in done.stdout and "lan_server" not in done.stdout


async def test_commands_are_answered_with_not_allowed(start) -> None:
    rig = await start()
    result = await rig.backend.execute(OWNER, "dev_owner", "light.kitchen", "turn_on")
    assert (result["ok"], result["code"]) == (False, "not_allowed")
    await rig.backend.send(
        {"type": "stepup.request", "request_id": "s1", "member_id": OWNER, "device_id": "dev_owner",
         "entity_id": "lock.front", "action": "unlock", "params": {}}
    )
    assert await rig.backend.wait("error") == {"type": "error", "code": "not_allowed", "request_id": "s1"}
    assert rig.calls == []


# --- files --------------------------------------------------------------------------


def texts(name: str) -> dict[str, str]:
    def flat(node: Any, path: str) -> dict[str, str]:
        if isinstance(node, str):
            return {path: node}
        return {k: v for key, sub in node.items() for k, v in flat(sub, f"{path}.{key}".strip(".")).items()}

    return flat(json.loads((COMPONENT / name).read_text()), "")


def test_translations_have_the_same_keys_and_placeholders() -> None:
    source = texts("strings.json")
    assert texts("translations/en.json") == source
    for name in LANGUAGES:
        translated = texts(name)
        assert translated.keys() == source.keys()
        for key, text in translated.items():
            assert text.strip(), key
            assert set(re.findall(r"{\w+}", text)) == set(re.findall(r"{\w+}", source[key])), key


def test_every_flow_message_is_translated_and_used() -> None:
    code = (COMPONENT / "config_flow.py").read_text()
    keys = texts("strings.json")
    for kind in ("error", "abort"):
        for key in (k.rsplit(".", 1)[1] for k in keys if k.startswith(f"config.{kind}.")):
            assert f'"{key}"' in code, f"{kind} {key} is never shown"
    shown = re.findall(
        r'errors\["base"\] = "(\w+)"|_show_scan\("(\w+)"\)|return "(\w+)" if .* else "(\w+)"', code
    )
    assert {name for match in shown for name in match if name} == {
        k.rsplit(".", 1)[1] for k in keys if k.startswith("config.error.")
    }
    # The last two are chosen by an expression
    reasons = set(re.findall(r'reason="(\w+)"', code)) | {"claim_invalid", "untrusted_server"}
    assert reasons == {k.rsplit(".", 1)[1] for k in keys if k.startswith("config.abort.")}
    for step in re.findall(r'step_id="(\w+)"', code):
        assert any(k.startswith((f"config.step.{step}.", f"options.step.{step}.")) for k in keys)


def test_manifest() -> None:
    manifest = json.loads((COMPONENT / "manifest.json").read_text())
    assert (manifest["domain"], manifest["version"]) == (DOMAIN, const.VERSION) == ("home3d", "0.1.0")
    assert manifest["dependencies"] == [] and "recorder" in manifest["after_dependencies"]


def test_repository_ships_no_server_keys() -> None:
    assert json.loads((COMPONENT / "trust_roots.json").read_text()) == {"roots": {}}


def test_signature_vectors(tmp_path) -> None:
    def tool(*args: Any) -> str:
        command = [sys.executable, str(CONTRACT / "vectors_tool.py"), *map(str, args)]
        done = subprocess.run(command, capture_output=True, text=True)
        assert done.returncode == 0, done.stdout + done.stderr
        return done.stdout

    fresh = tmp_path / "fresh.json"
    tool("gen", fresh)
    sections = json.loads(fresh.read_text())
    names = {v["domain"].split(".")[1] for v in sections["tlv"] if v["expect"] == "bad_signature"}
    assert names == {"pair-claim", "link-proof", "device-register", "session", "request"}
    files = [fresh, *sorted((CONTRACT / "vectors").glob("signatures.*.json"))]
    assert tool("verify", *files).count("fail=0") == len(files)
    # A verifier that accepts everything would be worthless
    broken = sections["tlv"][0] | {"expect": "bad_signature"}
    fresh.write_text(json.dumps(sections | {"tlv": [broken]}))
    with pytest.raises(AssertionError, match="fail=1"):
        tool("verify", fresh)


@pytest.mark.parametrize("case", FINGERPRINTS, ids=lambda case: case["name"])
def test_approval_key_fingerprint_matches_contract_vectors(case) -> None:
    assert approval_key_fingerprint(case["approval_pubkey"]) == case["fingerprint"]
