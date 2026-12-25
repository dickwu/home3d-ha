"""Pairing through the config flow, over real HTTP."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace

import pytest
from app_sim import App, Refused, x963
from cryptography.hazmat.primitives.asymmetric import ed25519
from homeassistant.data_entry_flow import FlowResultType

from custom_components.home3d.const import DOMAIN, VERSION
from custom_components.home3d.signing import approval_key_fingerprint


def user_input(backend) -> dict:
    return {"backend_url": backend.http_url, "realtime_url": backend.ws_url}


async def begin(hass, backend) -> dict:
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": "user"})
    assert result["step_id"] == "user"
    fields = {str(key) for key in result["data_schema"].schema}
    assert fields == {"backend_url", "realtime_url"}  # no LAN settings while the LAN server is off
    return await hass.config_entries.flow.async_configure(result["flow_id"], user_input(backend))


async def test_pairing(hass, backend, http) -> None:
    result = await begin(hass, backend)
    assert (result["type"], result["step_id"]) == (FlowResultType.FORM, "scan")
    selector = next(iter(result["data_schema"].schema.values()))
    qr = selector.config["data"]
    code = qr.removeprefix("HOME3D1:")
    assert len(code) == 16 and result["description_placeholders"]["code"] == qr
    # The backend never saw the code
    (session,) = backend.sessions.values()
    assert code not in json.dumps(backend.sessions) and session["version"] == VERSION

    flow_id = result["flow_id"]
    result = await hass.config_entries.flow.async_configure(flow_id, {})
    assert result["errors"] == {"base": "not_claimed"}

    app = App("home_a", "mem_owner", "dev_owner")
    await app.pair(http, backend.http_url, qr)
    result = await hass.config_entries.flow.async_configure(flow_id, {})
    assert result["step_id"] == "confirm"
    assert result["description_placeholders"]["home_name"] == "Lake House"
    assert result["description_placeholders"]["fingerprint"] == approval_key_fingerprint(
        x963(app.approval_key)
    )
    assert not hass.config_entries.async_entries(DOMAIN)  # nothing until the HA admin confirms
    result = await hass.config_entries.flow.async_configure(flow_id, {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    assert code not in json.dumps(dict(entry.data))
    await backend.wait("registry.sync")
    await hass.config_entries.async_unload(entry.entry_id)


@pytest.mark.parametrize("field", ["approval_pubkey", "device_pubkey", "home_id", "app_mac", "sig"])
async def test_backend_cannot_swap_parts_of_the_claim(hass, backend, http, field) -> None:
    result = await begin(hass, backend)
    app, evil = (App("home_a", "mem_owner", "dev_owner") for _ in range(2))
    await app.pair(http, backend.http_url, result["description_placeholders"]["code"])
    session = next(iter(backend.sessions.values()))
    session["claim"][field] = {
        "approval_pubkey": x963(evil.approval_key), "device_pubkey": x963(evil.device_key),
        "home_id": "home_b", "app_mac": "A" * 43, "sig": "A" * 86,
    }[field]
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert (result["type"], result["reason"]) == (FlowResultType.ABORT, "claim_invalid")


async def test_app_detects_a_swapped_plugin_key(hass, backend, http) -> None:
    result = await begin(hass, backend)
    next(iter(backend.sessions.values()))["spki_sha256"] = "A" * 43
    with pytest.raises(Refused, match="bad_signature"):
        await App("home_a", "m", "d").pair(
            http, backend.http_url, result["description_placeholders"]["code"]
        )


async def test_insecure_urls_and_dead_backend(hass, backend) -> None:
    for change, error in (
        ({"backend_url": "http://192.0.2.1"}, "insecure_url"),
        ({"realtime_url": "ws://192.0.2.1"}, "insecure_url"),
        ({"backend_url": "http://127.0.0.1:1"}, "cannot_connect"),
    ):
        result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": "user"})
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"], user_input(backend) | change
        )
        assert result["errors"] == {"base": error}


async def claimed(hass, backend, http) -> dict:
    result = await begin(hass, backend)
    app = App("home_a", "mem_owner", "dev_owner")
    await app.pair(http, backend.http_url, result["description_placeholders"]["code"])
    return result


@pytest.mark.parametrize("case", ["wrong-root", "expired", "missing", "unsigned"])
async def test_server_without_a_valid_certificate(hass, backend, http, case) -> None:
    result = await claimed(hass, backend, http)
    backend.certificate = {
        "wrong-root": backend.certify(1, root=ed25519.Ed25519PrivateKey.generate()),
        "expired": backend.certify(1, not_after=1_700_000_000),
        "missing": None,
        "unsigned": backend.certify(1) | {"s": "A" * 86},
    }[case]
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert (result["type"], result["reason"]) == (FlowResultType.ABORT, "untrusted_server")
    assert not hass.config_entries.async_entries(DOMAIN)


async def test_build_without_roots_refuses_to_pair(hass, backend, tmp_path, monkeypatch) -> None:
    roots = tmp_path / "none.json"
    roots.write_text('{"roots": {}}')
    monkeypatch.setattr("custom_components.home3d.trust.ROOTS_FILE", roots)
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": "user"})
    assert (result["type"], result["reason"]) == (FlowResultType.ABORT, "no_trust_roots")
    assert backend.sessions == {}


async def test_backend_error_codes(hass, backend, http) -> None:
    backend.pairing_error = "rate_limited"
    assert (await begin(hass, backend))["errors"] == {"base": "rate_limited"}
    backend.pairing_error = "bad_request"
    result = await begin(hass, backend)
    assert result["errors"] == {"base": "cannot_connect"}
    backend.pairing_error = ""
    result = await hass.config_entries.flow.async_configure(result["flow_id"], user_input(backend))
    assert result["step_id"] == "scan"


def shown_code(result) -> str:
    return result["description_placeholders"]["code"]


async def finish(hass, backend, http, result):
    """The app claims the shown code, the admin submits and confirms."""
    app = App("home_a", "mem_owner", "dev_owner")
    await app.pair(http, backend.http_url, shown_code(result))
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["step_id"] == "confirm"
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await backend.wait("registry.sync")  # logged in with the keys of this very code
    (entry,) = hass.config_entries.async_entries(DOMAIN)
    assert entry.data["identity"]["link_id"] == app.link_id == backend.link_id
    await hass.config_entries.async_unload(entry.entry_id)


async def test_late_claim_is_accepted(hass, backend, http, monkeypatch) -> None:
    """Claimed at 9:50, submitted at 10:05: only the backend decides whether the code is over."""
    result = await claimed(hass, backend, http)
    for session in backend.sessions.values():
        session["expired"] = True
    clock = SimpleNamespace(time=time.time, monotonic=lambda: time.monotonic() + 15 * 60)
    monkeypatch.setattr("custom_components.home3d.config_flow.time", clock)
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert (result["type"], result["step_id"]) == (FlowResultType.FORM, "confirm")
    assert len(backend.sessions) == 1
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await backend.wait("registry.sync")
    await hass.config_entries.async_unload(result["result"].entry_id)


@pytest.mark.parametrize("how", ["status", "404"])
async def test_expired_code_is_replaced_together_with_the_link(hass, backend, http, how) -> None:
    result = await begin(hass, backend)
    first_code, (first,) = shown_code(result), backend.sessions.values()
    if how == "status":
        first["expired"] = True
    else:
        backend.sessions.clear()
    backend.pairing_error = "rate_limited"  # no new code yet: the next submit tries again
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["errors"] == {"base": "rate_limited"}
    backend.pairing_error = ""
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["errors"] == {"base": "code_expired"} and shown_code(result) != first_code
    second = list(backend.sessions.values())[-1]
    for name in ("link_id", "link_pubkey", "spki_sha256", "code_hash"):
        assert second[name] != first[name]
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["errors"] == {"base": "not_claimed"}
    await finish(hass, backend, http, result)


@pytest.mark.parametrize("closed_at", ["scan", "confirm"])
async def test_closing_the_dialog_after_a_claim_and_starting_again(hass, backend, http, closed_at) -> None:
    result = await claimed(hass, backend, http)
    if closed_at == "confirm":
        result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
        assert result["step_id"] == "confirm"
    hass.config_entries.flow.async_abort(result["flow_id"])
    await finish(hass, backend, http, await begin(hass, backend))
    assert len({s["link_id"] for s in backend.sessions.values()}) == 2


async def test_removing_the_entry_removes_its_files(hass, start) -> None:
    from pathlib import Path

    rig = await start()
    await rig.backend.wait("link.token_stored")
    storage = Path(rig.engine._link_file.path).parent
    assert await hass.config_entries.async_unload(rig.entry.entry_id)
    files = sorted(storage.glob("home3d.*"))
    assert len(files) == 3 and all(f.stat().st_mode & 0o777 == 0o600 for f in files)
    await hass.config_entries.async_remove(rig.entry.entry_id)
    assert not list(storage.glob("home3d.*"))
