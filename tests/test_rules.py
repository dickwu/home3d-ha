"""Rules that are easier to test without sockets."""

from __future__ import annotations

from collections import Counter
from unittest.mock import AsyncMock, patch

import pytest

from custom_components.home3d.commands import build_call, is_sensitive
from custom_components.home3d.policy import TrustedClock
from custom_components.home3d.state_mirror import EntityView
from custom_components.home3d.tunnel import tunnel_url


async def test_lan_advertising_uses_ha_zeroconf(hass) -> None:
    """The production path. Mocked: this Mac must not multicast on real interfaces."""
    from custom_components.home3d.bonjour import Advertiser

    hass.config.components.add("zeroconf")
    fake = AsyncMock()
    with (
        patch("homeassistant.components.zeroconf.async_get_async_instance", AsyncMock(return_value=fake)),
        patch("homeassistant.components.network.async_get_enabled_source_ips", AsyncMock(return_value=[])),
    ):
        advertiser = Advertiser(hass, "lan")
        await advertiser.async_start("link_secret", 18443)
        info = fake.async_register_service.await_args.args[0]
        await advertiser.async_stop()
    assert (info.type, info.port) == ("_home3d._tcp.local.", 18443)
    assert set(info.properties) == {b"v", b"id"}
    assert "link_secret" not in str(info)
    fake.async_unregister_service.assert_awaited_once()

    fake.async_register_service.side_effect = RuntimeError("closed")
    with (
        patch("homeassistant.components.zeroconf.async_get_async_instance", AsyncMock(return_value=fake)),
        patch("homeassistant.components.network.async_get_enabled_source_ips", AsyncMock(return_value=[])),
    ):
        await Advertiser(hass, "lan").async_start("link_secret", 18443)  # a warning, not a failed setup
    fake.async_close.assert_not_awaited()  # HA owns the shared instance


def test_clock_never_runs_backwards() -> None:
    wall, mono = [1000.0], [0.0]
    clock = TrustedClock(0, lambda: wall[0], lambda: mono[0])
    assert clock.now() == 1000 and clock.trusted
    wall[0], mono[0] = 10.0, 5.0  # someone sets the clock back
    assert clock.now() == 1005 and not clock.trusted
    # and after a restart with a dead RTC the stored mark still counts
    assert TrustedClock(5000, lambda: 10.0, lambda: 0.0).now() == 5000


@pytest.mark.parametrize(
    ("mode", "new", "sensitive"),
    [("heat", "off", True), ("auto", "cool", True), ("heat_cool", "fan_only", True),
     ("heat", "auto", False), ("off", "heat", False), ("cool", "off", False),
     ("unavailable", "off", True), ("unknown", "off", True)],
)
def test_leaving_heating_is_sensitive(mode, new, sensitive) -> None:
    call = build_call("climate.x", "set_hvac_mode", {"hvac_mode": new})
    view = EntityView("climate.x", mode, {}, frozenset())
    assert is_sensitive(call, {"climate.x": view}.get, set(), set(), "°C") is sensitive


@pytest.mark.parametrize(
    ("value", "unit", "sensitive"),
    [("10", "°C", False), ("30", "°C", False), ("30.1", "°C", True),
     ("68", "°F", False), ("49", "°F", True), ("87", "°F", True)],
)
def test_temperature_limits_respect_the_unit(value, unit, sensitive) -> None:
    call = build_call("climate.x", "set_temperature", {"temperature": value})
    view = EntityView("climate.x", "heat", {}, frozenset())
    assert is_sensitive(call, {"climate.x": view}.get, set(), set(), unit) is sensitive


@pytest.mark.parametrize("key", ["entity_id", "group_entities"])
def test_nested_group_with_a_garage_door(key) -> None:
    views = {
        "cover.all": EntityView("cover.all", "closed", {key: ["cover.inner"]}, frozenset()),
        "cover.inner": EntityView("cover.inner", "closed", {key: ["cover.g", "cover.all"]}, frozenset()),
        "cover.g": EntityView("cover.g", "closed", {}, frozenset({"garage"})),
    }
    call = build_call("cover.all", "open", {})
    ordinary = set(views)
    assert is_sensitive(call, views.get, ordinary, set(), "°C")
    views["cover.g"] = EntityView("cover.g", "closed", {}, frozenset({"blind"}))
    assert not is_sensitive(call, views.get, ordinary, set(), "°C")


def test_shared_nested_groups_are_visited_once() -> None:
    """Four layers of 60 groups that all contain each other's next layer: 13 million paths, 240 groups."""
    layers = [[f"light.l{layer}_{n}" for n in range(60)] for layer in range(4)]
    views = {
        e: EntityView(e, "on", {"entity_id": below}, frozenset())
        for layer, below in zip(layers, [*layers[1:], []], strict=True) for e in layer
    }
    views["light.all"] = EntityView("light.all", "on", {"entity_id": layers[0]}, frozenset())
    lookups = Counter()

    def lookup(entity_id: str) -> EntityView | None:
        lookups[entity_id] += 1
        return views.get(entity_id)

    assert not is_sensitive(build_call("light.all", "turn_on", {}), lookup, set(), set(), "°C")
    assert len(lookups) == 241 and set(lookups.values()) == {1}


@pytest.mark.parametrize("url", ["ws://example.com", "http://x", "ws://127.0.0.1.evil.com"])
def test_plain_ws_only_to_localhost(url) -> None:
    with pytest.raises(ValueError):
        tunnel_url(url)
