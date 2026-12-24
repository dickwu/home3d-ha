"""Shared fixtures. Every socket here is a real 127.0.0.1 socket."""

from __future__ import annotations

import json
import sys
import time
from collections.abc import AsyncGenerator, Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from homeassistant.core import HomeAssistant, ServiceCall
from homeassistant.helpers import area_registry as ar, entity_registry as er
from pytest_homeassistant_custom_component.common import MockConfigEntry

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

from app_sim import App, Refused, x963  # noqa: E402
from mock_backend import MockBackend  # noqa: E402

from custom_components.home3d import const  # noqa: E402
from custom_components.home3d.const import DOMAIN  # noqa: E402
from custom_components.home3d.engine import Home3DEngine  # noqa: E402
from custom_components.home3d.identity import LinkIdentity  # noqa: E402

DAY = 86_400
OWNER, RESIDENT, GUEST, PANEL = "mem_owner", "mem_res", "mem_guest", "mem_panel"

# (domain, object_id, state, attributes)
ENTITIES = [
    ("light", "kitchen", "off", {"brightness": 10, "access_token": "SECRET", "effect": "x"}),
    ("light", "hidden", "off", {}),
    ("switch", "pump", "off", {}),
    ("switch", "kettle", "off", {}),
    ("input_boolean", "auto_garage", "off", {}),
    ("climate", "hall", "heat", {"temperature": 20}),
    ("cover", "garage", "closed", {"device_class": "garage"}),
    ("cover", "blind", "closed", {"device_class": "blind"}),
    ("cover", "group", "closed", {"entity_id": ["cover.blind", "cover.garage"]}),
    ("lock", "front", "locked", {}),
    ("sensor", "power", "12", {"unit_of_measurement": "W"}),
    ("button", "homelink", "unknown", {}),
    ("person", "someone", "home", {"latitude": 1.0}),
]
SERVICES = {
    "light": ["turn_on", "turn_off"], "switch": ["turn_on", "turn_off"],
    "input_boolean": ["turn_on", "turn_off"], "climate": ["set_temperature", "set_hvac_mode"],
    "cover": ["open_cover", "close_cover", "stop_cover"], "lock": ["lock", "unlock", "open"],
    "button": ["press"], "script": ["turn_on"], "scene": ["turn_on"],
    "automation": ["trigger", "turn_on"],
}


def rows(level: str = "control_sensitive", **over: str) -> dict[str, Any]:
    table = {
        f"{domain}.{name}": {"level": level, "attrs": ["brightness", "access_token", "temperature"]}
        for domain, name, _, _ in ENTITIES
        if name != "hidden" and domain != "person"
    }
    for key, value in over.items():
        table[key.replace("__", ".")]["level"] = value
    return table


def member(role: str, kind: str, entities: dict[str, Any] | None = None, **over: Any) -> dict[str, Any]:
    return {"role": role, "kind": kind, "expires_at": None, "history_from": None,
            "entities": rows() if entities is None else entities} | over


def members(**over: Any) -> dict[str, Any]:
    base = {
        OWNER: member("owner", "resident"),
        RESIDENT: member("adult", "resident"),
        PANEL: member("panel", "panel", rows("control")),
        GUEST: member("guest", "guest", rows("control"), expires_at=int(time.time()) + 30 * DAY),
    }
    return base | over


async def quiet(backend: MockBackend, kind: str, seconds: float = 0.4) -> None:
    with pytest.raises(TimeoutError):
        await backend.wait(kind, timeout=seconds)


async def reload(rig: Rig) -> None:
    """What a restart of HA does to the plugin: everything comes back from disk."""
    assert await rig.hass.config_entries.async_reload(rig.entry.entry_id)
    rig.engine = rig.entry.runtime_data.engine


@dataclass
class Rig:
    hass: HomeAssistant
    backend: MockBackend
    entry: MockConfigEntry
    engine: Home3DEngine
    http: aiohttp.ClientSession
    owner: App
    calls: list[ServiceCall]
    make_app: Callable[[str, str], App]
    open: list[Any] = field(default_factory=list)

    @property
    def port(self) -> int:
        assert self.engine.lan is not None
        return self.engine.lan.port

    def grant(self, app: App, **kwargs: Any) -> dict[str, str]:
        return self.backend.grant(app.member_id, app.device_id, x963(app.device_key), **kwargs)

    async def lan(self, app: App | None = None, **kwargs: Any) -> Any:
        app = app or self.owner
        kwargs.setdefault("grant", self.grant(app))
        conn = await app.connect_lan(self.http, "127.0.0.1", self.port, **kwargs)
        self.open.append(conn)
        return conn

    async def lan_code(self, entity_id: str, action: str) -> str:
        """The owner's refusal code, at login or for the command. "" if it was done."""
        try:
            conn = await self.lan(grant=self.grant(self.owner, ttl=30 * DAY))
            return (await conn.submit(entity_id, action)).get("code", "")
        except Refused as err:
            return err.code


@pytest.fixture(autouse=True)
def _environment(
    mock_recorder_before_hass: None, hass: HomeAssistant, enable_custom_integrations: None,
    socket_enabled: None, monkeypatch: Any, tmp_path: Path,
) -> None:
    hass.config.config_dir = str(tmp_path / "config")
    monkeypatch.setattr("custom_components.home3d.tunnel.BACKOFF_MIN", 0.05)
    monkeypatch.setattr("custom_components.home3d.tunnel.BACKOFF_MAX", 0.2)


@pytest.fixture
def phase2(monkeypatch: Any) -> None:
    """Commands and the LAN server, which are switched off in the released plugin."""
    monkeypatch.setattr(const, "ENABLE_CONTROL", True)
    monkeypatch.setattr(const, "ENABLE_LAN", True)


@pytest.fixture
async def backend(tmp_path: Path, monkeypatch: Any) -> AsyncGenerator[MockBackend]:
    mock = MockBackend()
    roots = tmp_path / "trust_roots.json"
    roots.write_text(json.dumps({"roots": mock.roots}))
    monkeypatch.setattr("custom_components.home3d.trust.ROOTS_FILE", roots)
    await mock.start()
    yield mock
    await mock.stop()
    assert mock.invalid == []  # every frame of every test follows messages.schema.json


@pytest.fixture
async def http() -> AsyncGenerator[aiohttp.ClientSession]:
    async with aiohttp.ClientSession() as session:
        yield session


@pytest.fixture
async def start(
    hass: HomeAssistant, backend: MockBackend, http: aiohttp.ClientSession
) -> AsyncGenerator[Callable[..., Awaitable[Rig]]]:
    """Factory: a paired plugin with entities. ``offline_for`` = seconds since last contact."""
    entries: list[MockConfigEntry] = []
    rigs: list[Rig] = []

    async def make(
        *, offline_for: int | None = None, policy_members: dict[str, Any] | None = None,
        epoch: int = 5, options: dict[str, Any] | None = None,
    ) -> Rig:
        identity = await hass.async_add_executor_job(LinkIdentity.generate)
        backend.link_id, backend.link_pubkey = identity.link_id, identity.link_pubkey

        def make_app(member_id: str, device_id: str) -> App:
            app = App(backend.home_id, member_id, device_id)
            app.link_id, app.link_pubkey = identity.link_id, identity.link_pubkey
            app.spki_sha256 = identity.spki_sha256
            return app

        owner = make_app(OWNER, "dev_owner")
        calls: list[ServiceCall] = []
        area = ar.async_get(hass).async_get_or_create("Hall")
        for domain, name, state, attrs in ENTITIES:
            reg = er.async_get(hass).async_get_or_create(
                domain, "test", name, suggested_object_id=name,
                original_device_class=attrs.get("device_class"), original_name=name.title(),
            )
            er.async_get(hass).async_update_entity(reg.entity_id, area_id=area.id)
            hass.states.async_set(reg.entity_id, state, attrs)
        hass.states.async_set("light.no_unique_id", "on")

        policy = backend.policy(epoch, policy_members or members())
        backend.on_connect = [{"type": "policy.push", "policy": policy}]
        entry = MockConfigEntry(
            domain=DOMAIN, unique_id=identity.link_id, title=backend.home_name, options=options or {},
            data={
                "backend_url": backend.http_url, "realtime_url": backend.ws_url,
                "lan_host": "127.0.0.1", "lan_port": 0, "advertise": "off",
                "identity": identity.as_dict(), "home_id": backend.home_id,
                "home_name": backend.home_name, "backend_key": backend.certificate,
                "paired_at": int(time.time()) - (offline_for or 0),
                "owner_device_id": owner.device_id,
                "owner_approver": {"member_id": OWNER, "approval_pubkey": x963(owner.approval_key)},
            },
        )
        entry.add_to_hass(hass)
        entries.append(entry)
        backend.refuse = offline_for is not None
        assert await hass.config_entries.async_setup(entry.entry_id)
        # After setup: our own switch platform loads HA's real switch services.
        for domain, services in SERVICES.items():
            for service in services:
                hass.services.async_register(domain, service, calls.append)
        engine = entry.runtime_data.engine
        if offline_for is None:
            await backend.wait("policy.applied")
        else:  # the plugin still holds the policy it got before the outage
            engine.store.apply_policy(policy)
        rigs.append(Rig(hass, backend, entry, engine, http, owner, calls, make_app))
        return rigs[-1]

    yield make
    for conn in [conn for rig in rigs for conn in rig.open]:
        await conn.close()
    for entry in filter(lambda e: hass.config_entries.async_get_entry(e.entry_id), entries):
        await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()
