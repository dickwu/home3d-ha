"""history.query against a real recorder with an in-memory database."""

from __future__ import annotations

import asyncio
import time
from datetime import timedelta

import pytest
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.components.recorder.common import async_wait_recording_done

from custom_components.home3d.const import HISTORY_MAX_RANGE
from custom_components.home3d.history import Thinner

from .conftest import DAY, OWNER, RESIDENT, member, members, rows

HOUR = 3600


@pytest.fixture
def mock_recorder_before_hass(async_test_recorder) -> None:
    """The harness wants the database to be there before ``hass``."""


@pytest.fixture
async def rig(recorder_mock, hass, start):
    table = rows()
    table["sensor.power"]["attrs"] = []
    limited = {"sensor.power": {"level": "view", "attrs": []}}
    rig = await start(
        policy_members=members(
            mem_owner=member("owner", "resident", table),
            mem_res=member("tenant", "resident", limited, history_from=int(time.time()) - HOUR),
        )
    )
    rig.now = int(time.time())
    return rig


async def record(rig, entity_id: str, values: list[tuple[float, str]]) -> None:
    for ts, state in values:
        rig.hass.states.async_set_internal(
            entity_id, state, {}, False, None, None, timestamp=float(ts)
        )
    await async_wait_recording_done(rig.hass)


async def ask(rig, *entity_ids: str, start: int, end: int, member_id: str = OWNER, points: int = 400,
              request_id: str = "h1") -> dict:
    await rig.backend.send(
        {"type": "history.query", "request_id": request_id, "member_id": member_id,
         "entity_ids": list(entity_ids), "start": start, "end": end, "max_points": points}
    )
    async with asyncio.timeout(10):
        while True:
            for kind in ("history.result", "error"):
                for msg in rig.backend.inbox:
                    if msg["type"] == kind and msg.get("request_id") == request_id:
                        rig.backend.inbox.remove(msg)
                        return msg
            await asyncio.sleep(0.02)


async def test_exact_values(rig) -> None:
    now = rig.now
    await record(rig, "sensor.power", [(now - 300, "1"), (now - 200, "2"), (now - 100, "3")])
    await record(rig, "lock.front", [(now - 150, "unlocked"), (now - 50, "unavailable")])
    answer = await ask(rig, "sensor.power", "lock.front", start=now - 250, end=now - 10)
    assert answer["series"] == [
        {"entity_id": "sensor.power", "points": [[now - 200, "2"], [now - 100, "3"]]},
        {"entity_id": "lock.front", "points": [[now - 150, "unlocked"], [now - 50, "unavailable"]]},
    ]
    assert (await ask(rig, "sensor.power", start=now - 250, end=now - 150))["series"][0]["points"] == [
        [now - 200, "2"]
    ]


async def test_downsampling_keeps_the_peaks(rig) -> None:
    now = rig.now
    values = [(now - 5000 + n * 2, str(n % 10)) for n in range(2000)]
    values[1234] = (values[1234][0], "999.5")
    await record(rig, "sensor.power", values)
    (series,) = (await ask(rig, "sensor.power", start=now - 5000, end=now, points=50))["series"]
    points = series["points"]
    assert 20 < len(points) <= 50
    assert [ts for ts, _ in points] == sorted({ts for ts, _ in points})
    assert [values[1234][0], "999.5"] in points
    assert all(now - 5000 <= ts <= now for ts, _ in points)


async def test_one_invisible_entity_refuses_everything(rig) -> None:
    now = rig.now
    for number, ids in enumerate(
        (["sensor.power", "light.kitchen"], ["sensor.none"], ["light.no_unique_id"])
    ):
        answer = await ask(
            rig, *ids, start=now - 10, end=now, member_id=RESIDENT, request_id=f"r{number}"
        )
        assert answer == {"type": "error", "code": "not_visible", "request_id": f"r{number}"}
    # In the policy row, but not something this plugin shares (the presence option is off)
    table = members()
    table[OWNER]["entities"]["person.someone"] = {"level": "view", "attrs": []}
    await rig.backend.send({"type": "policy.push", "policy": rig.backend.policy(6, table)})
    assert (await ask(rig, "person.someone", start=now - 10, end=now))["code"] == "not_visible"
    assert (await ask(rig, "sensor.power", start=1, end=2, member_id="mem_x"))["code"] == "not_visible"
    await rig.backend.send(
        {"type": "revocations.push", "revocations": rig.backend.revocations(1, [], [OWNER])}
    )
    assert (await ask(rig, "sensor.power", start=1, end=2))["code"] == "not_visible"


async def test_history_from(rig) -> None:
    """A floor-restricted member sees nothing from before the restriction, not even the time of it."""
    now, limit = rig.now, rig.engine.store.policy["members"][RESIDENT]["history_from"]
    await record(rig, "sensor.power", [(limit - 500, "11"), (limit - 100, "22"), (limit + 60, "33")])
    (series,) = (await ask(rig, "sensor.power", start=now - DAY, end=now, member_id=RESIDENT))["series"]
    assert "11" not in [state for _, state in series["points"]]
    assert min(ts for ts, _ in series["points"]) >= limit
    assert [limit + 60, "33"] in series["points"]
    earlier = await ask(rig, "sensor.power", start=now - DAY, end=limit - 50, member_id=RESIDENT)
    assert earlier["series"] == [{"entity_id": "sensor.power", "points": []}]


async def test_expired_member(rig) -> None:
    table = members(mem_owner=member("owner", "resident", expires_at=rig.now - 1))
    await rig.backend.send({"type": "policy.push", "policy": rig.backend.policy(6, table)})
    assert (await ask(rig, "sensor.power", start=1, end=2))["code"] == "not_visible"


@pytest.mark.parametrize(
    "change",
    [{"entity_ids": []}, {"entity_ids": ["sensor.power"] * 21}, {"entity_ids": [1]},
     {"entity_ids": "sensor.power"}, {"start": 10, "end": 10}, {"start": 20, "end": 10},
     {"start": "1"}, {"start": -5}, {"end": None}, {"max_points": 0}, {"max_points": True}],
    ids=str,
)
async def test_malformed(rig, change) -> None:
    query = {"type": "history.query", "request_id": "bad", "member_id": OWNER,
             "entity_ids": ["sensor.power"], "start": 10, "end": 20, "max_points": 10}
    await rig.backend.send(query | change)
    assert (await rig.backend.wait("error", request_id="bad"))["code"] == "bad_request"


async def test_range_and_point_limits(rig, monkeypatch) -> None:
    seen = []

    async def query(_hass, entity_ids, start, end, points):
        seen.append((entity_ids, start, end, points))
        return []

    monkeypatch.setattr("custom_components.home3d.history.async_query", query)
    await ask(rig, "sensor.power", "sensor.power", start=0, end=rig.now + 10 * DAY, points=10**9)
    ((ids, start, end, points),) = seen
    assert ids == ["sensor.power"]
    assert end <= rig.now + 60  # nothing from the future
    assert end - start == HISTORY_MAX_RANGE == 31 * DAY
    assert points == 2000


async def test_long_range_uses_statistics(rig) -> None:
    from homeassistant.components.recorder.models import StatisticMeanType
    from homeassistant.components.recorder.statistics import async_import_statistics

    hour = dt_util.utcnow().replace(minute=0, second=0, microsecond=0)
    first = hour - timedelta(days=20)
    count = 20 * 24 - 2
    async_import_statistics(
        rig.hass,
        {"statistic_id": "sensor.power", "source": "recorder", "name": None, "has_sum": False,
         "mean_type": StatisticMeanType.ARITHMETIC, "unit_class": "power", "unit_of_measurement": "W"},
        [{"start": first + timedelta(hours=n), "mean": 100 + n / 3, "min": 0, "max": 9999}
         for n in range(count)],
    )
    await async_wait_recording_done(rig.hass)
    recent = (hour - timedelta(minutes=30)).timestamp()
    await record(rig, "sensor.power", [(recent, "555")])
    answer = await ask(rig, "sensor.power", start=rig.now - 25 * DAY, end=rig.now, points=2000)
    points = answer["series"][0]["points"]
    assert points[0] == [first.timestamp(), "100.0"]
    assert points[1] == [first.timestamp() + HOUR, "100.333"]
    assert [recent, "555"] in points  # the last hours come from the plain states
    assert count < len(points) <= count + 3


async def test_too_many_at_once(rig, monkeypatch) -> None:
    gate = asyncio.Event()

    async def slow(*_args):
        await gate.wait()
        return []

    monkeypatch.setattr("custom_components.home3d.history.async_query", slow)
    for number in range(5):
        await rig.backend.send(
            {"type": "history.query", "request_id": f"q{number}", "member_id": OWNER,
             "entity_ids": ["sensor.power"], "start": 1, "end": 2, "max_points": 5}
        )
    assert await rig.backend.wait("error") == {
        "type": "error", "code": "rate_limited", "request_id": "q4",
    }
    gate.set()
    for number in range(4):
        await rig.backend.wait("history.result", request_id=f"q{number}")


async def test_policy_change_while_reading(rig, monkeypatch) -> None:
    gate, reading = asyncio.Event(), asyncio.Event()

    async def slow(*_args):
        reading.set()
        await gate.wait()
        return []

    monkeypatch.setattr("custom_components.home3d.history.async_query", slow)
    pending = asyncio.create_task(ask(rig, "sensor.power", start=1, end=2))
    await reading.wait()
    left = members()
    del left[OWNER]
    await rig.backend.send({"type": "policy.push", "policy": rig.backend.policy(6, left)})
    await rig.backend.wait("policy.applied", policy_epoch=6)
    gate.set()
    assert (await pending)["code"] == "not_visible"


async def test_without_a_recorder(start) -> None:
    rig = await start()
    assert (await ask(rig, "sensor.power", start=1, end=2))["code"] == "unavailable"


def test_thinner_other_states_keep_the_last_of_each_slot() -> None:
    thinner = Thinner(0, 100, 4)
    for ts in range(0, 100, 5):
        thinner.add(ts, "on" if ts % 10 else "off")
    assert thinner.points() == [[45, "on"], [95, "on"]]
    single = Thinner(0, 100, 1)
    for ts in range(10):
        single.add(ts, str(ts))
    assert len(single.points()) == 1


async def test_switch_turned_off_while_reading(rig, monkeypatch) -> None:
    gate, reading = asyncio.Event(), asyncio.Event()

    async def slow(*_args):
        reading.set()
        await gate.wait()
        return []

    monkeypatch.setattr("custom_components.home3d.history.async_query", slow)
    pending = asyncio.create_task(ask(rig, "sensor.power", start=1, end=2))
    await reading.wait()
    await rig.engine.async_set_remote_access(False)
    gate.set()
    assert (await pending)["code"] == "forbidden"
