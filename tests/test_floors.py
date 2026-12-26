"""v3.2 §3.7 plugin floor check and §8.4 step-up floor name."""

from __future__ import annotations

import asyncio
import time

import pytest
from homeassistant.helpers import area_registry as ar, floor_registry as fr

from custom_components.home3d.policy import PolicyStore, TrustedClock
from custom_components.home3d.signing import SignatureError
from custom_components.home3d.trust import BackendTrust

from .conftest import RESIDENT, member

pytestmark = pytest.mark.usefixtures("phase2")


def test_plugin_floor_check_hides_mismatched_and_allows_exception() -> None:
    from mock_backend import MockBackend
    server = MockBackend()
    now = int(time.time())
    live_floors = {"light.suite": "b1", "lock.front_door": "1f", "light.bedroom": "2f"}
    trust = BackendTrust(server.roots)
    trust.accept(server.certificate, now)
    store = PolicyStore(
        server.home_id,
        server.link_id,
        trust,
        TrustedClock(),
        now,
        floor_lookup=live_floors.get,
    )
    table = {
        "light.suite": {"level": "control", "attrs": ["brightness"], "ha_floor_id": "b1", "exception": False},
        "lock.front_door": {
            "level": "view",
            "attrs": ["friendly_name"],
            "ha_floor_id": "1f",
            "exception": True,
        },
        "light.bedroom": {"level": "view", "attrs": ["brightness"]},
    }
    store.apply_policy(server.policy(1, {RESIDENT: member("tenant", "resident", table)}))

    assert store.level(RESIDENT, "light.suite") == 2
    assert "light.suite" in store.visible(RESIDENT)
    assert "lock.front_door" in store.visible(RESIDENT)
    assert "light.bedroom" in store.visible(RESIDENT)

    # HA moves area to another floor before backend recompiles: immediately hidden
    live_floors["light.suite"] = "2f"
    assert store.level(RESIDENT, "light.suite") == 0
    assert "light.suite" not in store.visible(RESIDENT)
    with pytest.raises(SignatureError) as err:
        store.history_from(RESIDENT, ["light.suite"])
    assert err.value.code == "not_visible"

    # Cross-floor exception bypasses the floor check
    live_floors["lock.front_door"] = "2f"
    assert store.level(RESIDENT, "lock.front_door") == 1
    assert "lock.front_door" in store.visible(RESIDENT)

    # Unrestricted row (no ha_floor_id) is unaffected
    live_floors["light.bedroom"] = "b1"
    assert store.level(RESIDENT, "light.bedroom") == 1


async def test_stepup_challenge_includes_floor_name(hass, start) -> None:
    floors = fr.async_get(hass)
    f1 = floors.async_create("1F", level=0)
    areas = ar.async_get(hass)
    rig = await start()
    entry = next(
        (a for a in areas.async_list_areas() if a.id == rig.engine.mirror.catalog["lock.front"].area_id), None
    )
    if entry is not None:
        areas.async_update(entry.id, floor_id=f1.floor_id)
    else:
        entry = areas.async_create("Entry", floor_id=f1.floor_id)
        from homeassistant.helpers import entity_registry as er
        er.async_get(hass).async_update_entity("lock.front", area_id=entry.id)
    await asyncio.sleep(0.6)
    await hass.async_block_till_done()

    conn = await rig.lan()
    body = await conn.stepup("lock.front", "unlock")
    assert body["floor"] == "1F"
    assert body["entity_id"] == "lock.front"
    assert body["action"] == "unlock"

