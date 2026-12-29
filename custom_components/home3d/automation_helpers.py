"""Automation policy hooks. No config or trace is served in P0."""

import re
from typing import Any

from .automation_adapters import capabilities

__all__ = ["capabilities", "mask_result", "requires_approval"]

_ENTITY = re.compile(r"\b[a-z_][a-z0-9_]*\.[a-z0-9_]+\b")
_MASK = "[redacted]"
_SECRET = {"code", "password", "token", "access_token", "api_key", "secret"}
_INDIRECT = {"script", "scene", "shell_command", "python_script", "pyscript", "rest_command"}
_SENSITIVE = {
    "homeassistant.restart", "homeassistant.stop", "homeassistant.turn_on", "homeassistant.toggle",
    "hassio.host_reboot", "hassio.host_shutdown", "automation.trigger", "button.press",
    "lock.unlock", "lock.open", "cover.open_cover", "cover.open_cover_tilt",
    "cover.set_cover_position", "cover.set_cover_tilt_position", "cover.toggle", "cover.toggle_tilt",
    "valve.open_valve", "valve.set_valve_position", "valve.toggle",
    "hassio.addon_restart", "hassio.addon_stop", "hassio.addon_stdin",
    "homeassistant.reload_all", "mqtt.publish",
}


def requires_approval(op: str, config: dict) -> bool:
    """Runs have no trusted resolved config in P0. Never trust an app's description of a run."""
    if op.endswith(".run"):
        return True
    if not op.endswith(".save"):
        return False

    def sensitive(value: Any) -> bool:
        if isinstance(value, list):
            return any(map(sensitive, value))
        if not isinstance(value, dict):
            return False
        if value.keys() & {"use_blueprint", "service_template", "scene"}:
            return True
        for field in ("action", "service"):
            service = value.get(field)
            if isinstance(service, str):
                service = service.strip().lower()
                if (
                    service in _SENSITIVE
                    or service.partition(".")[0] in _INDIRECT
                    or service.startswith("alarm_control_panel.")
                    or service.partition(".")[2] in {
                        "open", "open_garage", "open_gate", "unlock", "restart", "shutdown", "disarm",
                    }
                    or "{" in service
                ):
                    return True
        # Device actions, including custom integrations with their own service names.
        if str(value.get("type", "")).lower() in {
            "unlock", "open", "open_cover", "open_gate", "open_garage", "disarm",
            "restart", "stop", "toggle", "press", "set_position",
        } or value.get("domain") == "alarm_control_panel":
            return True
        for key, item in value.items():
            if key.startswith(("lock.", "cover.", "alarm_control_panel.", "valve.")):
                return True  # Scene state reproduction may actuate this entity.
            if sensitive(item):
                return True
        return False

    return sensitive(config)


def mask_result(
    data: dict, visible: set[str], hidden_names: frozenset[str] = frozenset()
) -> dict:
    """Preserve item membership. Redact whole hidden state records, including sibling metadata."""
    def hidden(text: str) -> bool:
        return any(
            ref not in visible and not ref.startswith(("automation.", "script.", "scene."))
            for ref in _ENTITY.findall(text)
        )

    def hidden_name(text: str) -> bool:
        folded = text.casefold()
        return any(name and name.casefold() in folded for name in hidden_names)

    def mask(value: Any) -> Any:
        if isinstance(value, list):
            return [mask(item) for item in value]
        if isinstance(value, str):
            return _MASK if hidden(value) or hidden_name(value) else value
        if not isinstance(value, dict):
            return value
        target = value.get("target")
        if isinstance(target, dict) and "entity_id" in target and hidden(str(target["entity_id"])):
            # HA actions can put attributes, state and labels beside the target.
            return {"target": _MASK}
        refs = value.get("entity_id", [])
        refs = refs if isinstance(refs, list) else [refs]
        if any(
            not isinstance(ref, str)
            or (ref not in visible and not ref.startswith(("automation.", "scene.", "script.")))
            for ref in refs
        ):
            return {"entity_id": _MASK}
        result = {}
        for key, item in value.items():
            if hidden(key):
                result[_MASK] = _MASK
            elif key.lower() in _SECRET:
                result[key] = _MASK
            else:
                result[key] = mask(item)
        return result

    return mask(data)
