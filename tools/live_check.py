"""The steps of live_check.sh, which sets the environment and stops Home Assistant afterwards."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import aiohttp
import ha_admin
from app_sim import App
from mock_backend import MockBackend

TOOLS = Path(__file__).resolve().parent
LIGHT, LOCK, SENSOR = "light.bed_light", "lock.home_front_door", "sensor.home_bedroom_temperature"
MEMBER = "mem_owner"


def check(name: str, ok: bool, detail: Any = "") -> None:
    print("PASS " if ok else "FAIL ", name, detail, flush=True)
    if not ok:
        sys.exit(1)


async def live_ha(command: str) -> str:
    process = await asyncio.create_subprocess_exec(
        TOOLS / "live_ha.sh", command, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
    )
    output = (await process.communicate())[0].decode().strip()
    check(f"live_ha.sh {command}", process.returncode == 0, "\n" + output)
    return output


async def registry(backend: MockBackend, wanted: Any) -> dict[str, Any]:
    """The next registry.sync for which ``wanted`` is true."""
    async with asyncio.timeout(15):
        while not wanted(sync := await backend.wait("registry.sync", timeout=15)):
            pass
    return sync


def floors(sync: dict[str, Any]) -> dict[str, tuple[str, int | None]]:
    return {f["ha_floor_id"]: (f["name"], f["level"]) for f in sync["floors"]}


def area_floor(sync: dict[str, Any], area_id: str) -> str | None:
    return next(a["ha_floor_id"] for a in sync["areas"] if a["ha_area_id"] == area_id)


def entity(sync: dict[str, Any], entity_id: str) -> dict[str, Any]:
    return next(e for e in sync["entities"] if e["entity_id"] == entity_id)


async def drive_floors(ha: ha_admin.HA, backend: MockBackend) -> None:
    ground, upper = await ha.create_floor("1F", 0), await ha.create_floor("2F", 1)
    bedroom = await ha.create_area("Test Bedroom", ground)
    await ha.set_entity_area(SENSOR, bedroom)
    await ha.set_device_area(LIGHT, bedroom)
    sync = await registry(
        backend, lambda s: {entity(s, e)["ha_area_id"] for e in (SENSOR, LIGHT)} == {bedroom}
    )
    check("floors and area arrive", floors(sync) == {ground: ("1F", 0), upper: ("2F", 1)}, sync["floors"])
    check("area is on its floor", area_floor(sync, bedroom) == ground)

    await ha.set_area_floor(bedroom, upper)
    moved = await registry(backend, lambda s: area_floor(s, bedroom) == upper)
    check("moving an area raises the revision", moved["revision"] > sync["revision"], moved["revision"])
    await ha.update_floor(ground, name="Ground")
    await ha.update_floor(ground, level=None)
    sync = await registry(backend, lambda s: floors(s)[ground] == ("Ground", None))
    check("renamed floor without a level keeps its ID", ground in floors(sync), floors(sync))
    await ha.delete_floor(upper)
    sync = await registry(backend, lambda s: upper not in floors(s))
    check("deleted floor: the area stays, without a floor", area_floor(sync, bedroom) is None)


async def drive_entities(ha: ha_admin.HA, backend: MockBackend) -> None:
    await backend.send({"type": "watch.set", "watch": backend.watch([LIGHT, LOCK, SENSOR])})
    first = {s["entity_id"]: s["state"] for s in (await backend.wait("state.batch"))["states"]}
    check("states of the watched entities", first.keys() == {LIGHT, LOCK, SENSOR}, first)
    service = await ha.toggle(LIGHT)
    (row,) = (await backend.wait("state.batch"))["states"]
    check(f"{service} is seen", row["entity_id"] == LIGHT and row["state"] != first[LIGHT], row["state"])
    await ha.toggle(LOCK)
    event = (await backend.wait("event.batch"))["events"][0]
    check("lock event", (event["kind"], event["previous"], event["state"]) == ("lock", "locked", "unlocked"))

    start = int(time.time())
    for value in (22.5, 23.5):
        await asyncio.sleep(1.1)
        await ha.service(
            "input_number.set_value", {"entity_id": "input_number.bedroom_temperature", "value": value}
        )
    await asyncio.sleep(2.5)  # the recorder writes once a second
    query = {"type": "history.query", "member_id": MEMBER, "start": start - 60, "end": start + 60,
             "max_points": 400}
    await backend.send(query | {"request_id": "h1", "entity_ids": [SENSOR]})
    points = (await backend.wait("history.result"))["series"][0]["points"]
    check("history from the real recorder", [p[1] for p in points][-2:] == ["22.5", "23.5"], points)
    await backend.send(query | {"request_id": "h2", "entity_ids": [SENSOR, "light.nobody"]})
    check("history is refused as a whole", (await backend.wait("error"))["code"] == "not_visible")
    result = await backend.execute(MEMBER, "dev_owner", LIGHT, "turn_on")
    check("commands are off", result.get("code") == "not_allowed")


async def main() -> None:
    backend = MockBackend()
    backend.auto_policy_for = MEMBER
    await backend.start()
    Path(os.environ["HOME3D_TRUST_ROOTS"]).write_text(json.dumps({"roots": backend.roots}))
    try:
        await live_ha("start")
        async with aiohttp.ClientSession() as http:
            await ha_admin.onboard(http)
            ha = await ha_admin.HA.connect(http)
            code = await ha.pair_start({"backend_url": backend.http_url, "realtime_url": backend.ws_url})
            await App(backend.home_id, MEMBER, "dev_owner").pair(http, backend.http_url, code)
            shown = await ha.pair_finish()
            check("paired through the config flow", shown["home_name"] == backend.home_name)
            sync = await registry(backend, lambda s: s["entities"])
            check("first registry", sync["floors"] == [], f"{len(sync['entities'])} entities")
            await drive_floors(ha, backend)
            await drive_entities(ha, backend)
            await live_ha("sockets")
            check("entry is loaded", (await ha.entries())[0]["state"] == "loaded")
            found = set((await ha.call("get_config"))["components"]) & ha_admin.DISCOVERY
            check("HA runs without network discovery", not found, found or "")
            before = backend.revision

            await live_ha("stop")
            backend.inbox.clear()
            await live_ha("start")
            sync = await registry(backend, lambda s: entity(s, SENSOR))
            check("after a restart the token is accepted", backend.token is not None and not backend.frozen)
            check("the revision went up", sync["revision"] > before, sync["revision"])
            await live_ha("sockets")
        check("every frame follows the contract", backend.invalid == [], backend.invalid or "")
    finally:
        await backend.stop()


if __name__ == "__main__":
    asyncio.run(main())
