#!/usr/bin/env python3
"""Drives the local test Home Assistant of live_ha.sh on http://127.0.0.1:18123.

Tokens are throwaway and stay in $HOME3D_SCRATCH (default /tmp/home3d-phase1/ha).
IDs may be given as "none" to clear a floor, an area or a level.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any

import aiohttp

BASE = "http://127.0.0.1:18123"
CLIENT_ID = f"{BASE}/"
FLOW = f"{BASE}/api/config/config_entries/flow"
SCRATCH = Path(os.environ.get("HOME3D_SCRATCH") or "/tmp/home3d-phase1/ha")
TOKENS, PAIRING = SCRATCH / "ha_tokens.json", SCRATCH / "pairing_flow.json"
SERVERS = {
    "backend_url": os.environ.get("HOME3D_BACKEND_URL") or "http://127.0.0.1:18480",
    "realtime_url": os.environ.get("HOME3D_REALTIME_URL") or "ws://127.0.0.1:18481",
}
# Not in this list: "analytics", which HA's onboarding always loads. It sends nothing without consent.
DISCOVERY = {"zeroconf", "ssdp", "dhcp", "bluetooth", "usb", "default_config", "met", "radio_browser",
             "cloud"}
TOGGLES = {"lock": {"locked": "unlock", "unlocked": "lock"},
           "cover": {"closed": "open_cover", "open": "close_cover"}}


async def onboard(http: aiohttp.ClientSession) -> None:
    """Creates the admin user of a fresh config directory."""
    body = {"client_id": CLIENT_ID, "name": "Test Admin", "username": "admin",
            "password": secrets.token_urlsafe(16), "language": "en"}
    async with http.post(f"{BASE}/api/onboarding/users", json=body) as response:
        if response.status == 403:
            sys.exit("already onboarded")
        response.raise_for_status()
        code = (await response.json())["auth_code"]
    form = {"grant_type": "authorization_code", "code": code, "client_id": CLIENT_ID}
    async with http.post(f"{BASE}/auth/token", data=form) as response:
        response.raise_for_status()
        tokens = await response.json()
    TOKENS.touch(mode=0o600)
    TOKENS.write_text(json.dumps(tokens))
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    async with http.post(f"{BASE}/api/onboarding/integration", headers=headers,
                         json={"client_id": CLIENT_ID, "redirect_uri": f"{BASE}/?auth_callback=1"}) as r:
        r.raise_for_status()


async def access_token(http: aiohttp.ClientSession) -> str:
    tokens = json.loads(TOKENS.read_text())
    form = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": CLIENT_ID}
    async with http.post(f"{BASE}/auth/token", data=form) as response:
        response.raise_for_status()
        return (await response.json())["access_token"]


class HA:
    """Minimal client of the WebSocket API, plus the REST config flow."""

    def __init__(self, http: aiohttp.ClientSession, ws: aiohttp.ClientWebSocketResponse, token: str) -> None:
        self._http, self._ws, self._id = http, ws, 0
        self._headers = {"Authorization": f"Bearer {token}"}

    @classmethod
    async def connect(cls, http: aiohttp.ClientSession) -> HA:
        token = await access_token(http)
        ws = await http.ws_connect(f"{BASE}/api/websocket", max_msg_size=0)
        await ws.receive_json()
        await ws.send_json({"type": "auth", "access_token": token})
        if (await ws.receive_json())["type"] != "auth_ok":
            raise RuntimeError("Home Assistant refused the token")
        ha = cls(http, ws, token)
        while (await ha.call("get_config"))["state"] != "RUNNING":  # entities are still being added
            await asyncio.sleep(0.2)
        return ha

    async def call(self, kind: str, **fields: Any) -> Any:
        self._id += 1
        await self._ws.send_json({"id": self._id, "type": kind, **fields})
        while (msg := await self._ws.receive_json())["id"] != self._id or msg["type"] != "result":
            pass
        if not msg["success"]:
            raise RuntimeError(msg["error"])
        return msg["result"]

    # --- floors, areas, entities -----------------------------------------------------

    async def create_floor(self, name: str, level: int | None = None) -> str:
        return (await self.call("config/floor_registry/create", name=name, level=level))["floor_id"]

    async def update_floor(self, floor_id: str, **changes: Any) -> None:
        await self.call("config/floor_registry/update", floor_id=floor_id, **changes)

    async def delete_floor(self, floor_id: str) -> None:
        await self.call("config/floor_registry/delete", floor_id=floor_id)

    async def create_area(self, name: str, floor_id: str | None = None) -> str:
        return (await self.call("config/area_registry/create", name=name, floor_id=floor_id))["area_id"]

    async def set_area_floor(self, area_id: str, floor_id: str | None) -> None:
        await self.call("config/area_registry/update", area_id=area_id, floor_id=floor_id)

    async def set_entity_area(self, entity_id: str, area_id: str | None) -> None:
        await self.call("config/entity_registry/update", entity_id=entity_id, area_id=area_id)

    async def set_device_area(self, entity_id: str, area_id: str | None) -> None:
        """The area of the device, which its entities take over unless they have their own."""
        entry = await self.call("config/entity_registry/get", entity_id=entity_id)
        if entry["device_id"] is None:
            raise RuntimeError(f"{entity_id} belongs to no device")
        await self.call("config/device_registry/update", device_id=entry["device_id"], area_id=area_id)

    async def states(self) -> dict[str, str]:
        return {state["entity_id"]: state["state"] for state in await self.call("get_states")}

    async def service(self, name: str, data: dict[str, Any]) -> None:
        domain, service = name.split(".")
        await self.call("call_service", domain=domain, service=service, service_data=data)

    async def toggle(self, entity_id: str) -> str:
        """Returns the service it called."""
        domain, state = entity_id.split(".")[0], (await self.states())[entity_id]
        service = TOGGLES[domain][state] if domain in TOGGLES else "toggle"
        name = f"{domain if domain in TOGGLES else 'homeassistant'}.{service}"
        await self.service(name, {"entity_id": entity_id})
        return name

    # --- the integration ---------------------------------------------------------------

    async def entries(self) -> list[dict[str, Any]]:
        return await self.call("config_entries/get", domain="home3d")

    async def set_enabled(self, enabled: bool) -> None:
        for entry in await self.entries():
            await self.call("config_entries/disable", entry_id=entry["entry_id"],
                            disabled_by=None if enabled else "user")

    async def _flow(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        async with self._http.post(f"{FLOW}{path}", json=body, headers=self._headers) as response:
            if response.status != 200:
                raise RuntimeError(f"config flow: {response.status} {(await response.text())[:300]}")
            return await response.json()

    async def pair_start(self, servers: dict[str, str] = SERVERS) -> str:
        """Opens a pairing session and returns the text of the QR code (HOME3D1:...)."""
        form = await self._flow("", {"handler": "home3d"})
        if form["type"] == "form":
            form = await self._flow(f"/{form['flow_id']}", servers)
        if form["type"] != "form" or form["step_id"] != "scan":
            raise RuntimeError(f"no pairing code: {form.get('reason') or form.get('errors')}")
        PAIRING.write_text(json.dumps({"flow_id": form["flow_id"]}))
        return form["description_placeholders"]["code"]

    async def pair_finish(self) -> dict[str, str]:
        """After the app has claimed the code: confirms as HA admin and returns what HA showed."""
        path = f"/{json.loads(PAIRING.read_text())['flow_id']}"
        form = await self._flow(path, {})
        if form["type"] != "form" or form["step_id"] != "confirm":
            raise RuntimeError(f"not paired: {form.get('reason') or form.get('errors')}")
        shown = form["description_placeholders"]
        done = await self._flow(path, {})
        if done["type"] != "create_entry":
            raise RuntimeError(f"not paired: {done.get('reason') or done.get('errors')}")
        PAIRING.unlink()
        return shown


def optional(text: str) -> str | None:
    return None if text == "none" else text


def level(text: str) -> int | None:
    return None if text == "none" else int(text)


def parse_args() -> argparse.Namespace:
    raw = argparse.RawDescriptionHelpFormatter
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=raw)
    commands = parser.add_subparsers(dest="cmd", required=True)

    def command(name: str, text: str, *arguments: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=text)
        for argument in arguments:
            sub.add_argument(argument, type={"level": level}.get(argument, optional))
        return sub

    command("onboard", "create the admin user of a fresh config")
    command("components", "count the loaded components and name the ones that search the network")
    command("pair-start", "print a pairing code; servers from HOME3D_BACKEND_URL and HOME3D_REALTIME_URL")
    command("pair-finish", "confirm in HA after the app has claimed the code")
    command("entries", "show the Home3D entry")
    command("enable", "enable the Home3D entry")
    command("disable", "disable the Home3D entry")
    command("floors", "list floors with their areas")
    command("floor-create", "print the new floor_id", "name").add_argument("--level", type=level)
    command("floor-rename", "rename a floor", "floor_id", "name")
    command("floor-level", "set or clear the level", "floor_id", "level")
    command("floor-delete", "delete a floor", "floor_id")
    command("area-create", "print the new area_id", "name").add_argument("--floor", type=optional)
    command("area-floor", "move an area to a floor", "area_id", "floor_id")
    command("entity-area", "put an entity into an area of its own", "entity_id", "area_id")
    command("device-area", "put the device of an entity into an area", "entity_id", "area_id")
    command("state", "print states").add_argument("prefix", nargs="?", default="")
    command("toggle", "toggle a light, switch, lock, cover, ...", "entity_id")
    command("call", "call a service").add_argument("service", help="for example light.turn_on")
    commands.choices["call"].add_argument("data", type=json.loads, help="service data as JSON")
    return parser.parse_args()


async def run(ha: HA, args: argparse.Namespace) -> None:
    match args.cmd:
        case "components":
            loaded = set((await ha.call("get_config"))["components"])
            print(len(loaded), "components; network discovery:", sorted(loaded & DISCOVERY) or "none")
        case "pair-start":
            print(await ha.pair_start())
        case "pair-finish":
            print(json.dumps(await ha.pair_finish(), ensure_ascii=False))
        case "entries":
            for entry in await ha.entries():
                print({k: entry[k] for k in ("entry_id", "title", "state", "disabled_by", "reason")})
        case "enable" | "disable":
            await ha.set_enabled(args.cmd == "enable")
        case "floors":
            areas = await ha.call("config/area_registry/list")
            for floor in [*await ha.call("config/floor_registry/list"),
                          {"floor_id": None, "name": "(no floor)", "level": None}]:
                inside = [a["area_id"] for a in areas if a["floor_id"] == floor["floor_id"]]
                print(floor["floor_id"], floor["name"], f"level={floor['level']}", "areas:", *inside)
        case "floor-create":
            print(await ha.create_floor(args.name, args.level))
        case "floor-rename":
            await ha.update_floor(args.floor_id, name=args.name)
        case "floor-level":
            await ha.update_floor(args.floor_id, level=args.level)
        case "floor-delete":
            await ha.delete_floor(args.floor_id)
        case "area-create":
            print(await ha.create_area(args.name, args.floor))
        case "area-floor":
            await ha.set_area_floor(args.area_id, args.floor_id)
        case "entity-area":
            await ha.set_entity_area(args.entity_id, args.area_id)
        case "device-area":
            await ha.set_device_area(args.entity_id, args.area_id)
        case "state":
            for entity_id, state in (await ha.states()).items():
                if entity_id.startswith(args.prefix):
                    print(entity_id, state)
        case "toggle":
            print(await ha.toggle(args.entity_id))
        case "call":
            await ha.service(args.service, args.data)


async def main() -> None:
    args = parse_args()
    async with aiohttp.ClientSession() as http:
        if args.cmd == "onboard":
            await onboard(http)
            return
        try:
            await run(await HA.connect(http), args)
        except RuntimeError as err:
            sys.exit(str(err))


if __name__ == "__main__":
    asyncio.run(main())
