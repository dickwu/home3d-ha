"""Automation approval and read redaction policy."""

import re
from typing import Any

from .automation_adapters import capabilities

__all__ = ["capabilities", "mask_result", "requires_approval", "sensitive_actions"]

_ENTITY = re.compile(r"\b[a-z_][a-z0-9_]*\.[a-z0-9_]+\b")
_MASK = "[redacted]"
_SECRET = {
    "code", "pin", "password", "passcode", "token", "access_token", "api_key", "secret",
    "authorization", "webhook_id", "client_secret", "refresh_token", "private_key",
}
_INDIRECT = {"script", "scene", "shell_command", "python_script", "pyscript", "rest_command"}
_SENSITIVE = {
    "homeassistant.restart", "homeassistant.stop", "homeassistant.turn_on", "homeassistant.toggle",
    "hassio.host_reboot", "hassio.host_shutdown", "automation.trigger", "button.press",
    "lock.unlock", "lock.open", "cover.open_cover", "cover.open_cover_tilt",
    "cover.set_cover_position", "cover.set_cover_tilt_position", "cover.toggle", "cover.toggle_tilt",
    "valve.open_valve", "valve.set_valve_position", "valve.toggle",
    "hassio.addon_restart", "hassio.addon_stop", "hassio.addon_stdin",
    "homeassistant.reload_all", "mqtt.publish", "remote.send_command",
    "switch.turn_on", "switch.toggle", "input_boolean.turn_on", "input_boolean.toggle",
    "input_button.press", "hassio.addon_start",
}


def requires_approval(op: str, config: dict) -> bool:
    """Manual runs always require the enrolled approver, even with an empty payload."""
    if op.endswith(".run"):
        return True
    if not op.endswith(".save"):
        return False

    return bool(sensitive_actions(config))


def sensitive_actions(config: dict) -> list[str]:
    """Use the same decision for the confirmation prompt and the signed dispatch."""
    found: set[str] = set()

    def sensitive(value: Any) -> None:
        if isinstance(value, list):
            for child in value:
                sensitive(child)
        if not isinstance(value, dict):
            return
        found.update(value.keys() & {"use_blueprint", "service_template", "scene"})
        for field in ("action", "service"):
            service = value.get(field)
            if isinstance(service, str):
                service = service.strip().lower()
                if (
                    service in _SENSITIVE
                    or service.partition(".")[0] in _INDIRECT
                    or service.startswith("alarm_control_panel.")
                    or service.partition(".")[2] in {
                        "open", "open_garage", "open_gate", "unlock", "restart", "shutdown", "disarm", "stop",
                    }
                    or "{" in service
                ):
                    found.add(service if _ENTITY.fullmatch(service) else "service_template")
        # Device actions, including custom integrations with their own service names.
        kind = str(value.get("type", "action")).lower()
        domain = str(value.get("domain", "device")).lower()
        label = f"{domain}.{kind}"
        if (
            label in _SENSITIVE or domain == "alarm_control_panel"
            or kind in {
                "unlock", "open", "open_cover", "open_gate", "open_garage", "disarm", "open_tilt",
                "restart", "stop", "toggle", "press", "set_position", "set_tilt_position",
            }
        ):
            found.add(label if _ENTITY.fullmatch(label) else "device")
        for key, item in value.items():
            # State reproduction can also activate an indirect actuator or another script.
            target = key.lower().partition(".")[0]
            if "." in key and target in {
                "lock", "cover", "alarm_control_panel", "valve", "switch", "input_boolean",
                "button", "input_button", "automation", "script", "scene", "remote",
            }:
                found.add(f"scene.{target}")
            sensitive(item)

    sensitive(config)
    return sorted(found)


def mask_result(
    data: dict, visible: set[str] | None, hidden_names: frozenset[str] = frozenset()
) -> dict:
    """Mask whole state records. Managers (visible=None) still never receive PINs."""
    names = {name.casefold() for name in hidden_names if name}

    def hidden(text: str) -> bool:
        if visible is None:
            return False
        folded = text.casefold()
        return any(name in folded for name in names) or any(
            ref not in visible and not ref.startswith(("automation.", "script.", "scene."))
            for ref in _ENTITY.findall(folded)
        )

    def private_target(value: Any) -> bool:
        if isinstance(value, list):
            return any(map(private_target, value))
        if isinstance(value, dict):
            return any(hidden(k) or private_target(v) for k, v in value.items())
        return isinstance(value, str) and hidden(value)

    def mask(value: Any) -> Any:
        if isinstance(value, list):
            return [mask(item) for item in value]
        if isinstance(value, str):
            return _MASK if hidden(value) else value
        if not isinstance(value, dict):
            return value
        for field in ("target", "entity_id", "device_id", "entity", "source_entity", "target_entity"):
            if field in value and private_target(value[field]):
                return {field: _MASK}
        # Legacy service data can also carry the target beside other fields.
        for field in ("data", "data_template", "event_data"):
            record = value.get(field)
            if isinstance(record, dict) and any(
                private_target(record.get(k)) for k in ("entity_id", "device_id", "target")
            ):
                return {field: _MASK}
        # Script fields can pair a hidden default with free-form examples and descriptions.
        if isinstance(fields := value.get("fields"), dict):
            value = {**value, "fields": {
                key: _MASK if private_target(spec) else spec for key, spec in fields.items()
            }}
        # Blueprint input keys are author-defined. A hidden selector can have
        # sibling state values with no recognizable HA field name.
        if "input" in value and "path" in value and private_target(value["input"]):
            value = {**value, "input": _MASK}
        if value.keys() & {"state", "attributes", "from", "to", "above", "below"} and any(
            isinstance(field, str) and hidden(field) for field in value.values()
        ):
            return {"state": _MASK}
        result = {}
        for key, item in value.items():
            if hidden(key):
                result[_MASK] = _MASK
            elif key.casefold() in _SECRET or key.casefold().endswith(("_password", "_token", "_pin")):
                result[key] = _MASK
            elif key == "path" and "input" in value and isinstance(item, str) and item.endswith(".yaml"):
                result[key] = _MASK if any(name in item.casefold() for name in names) else item
            elif key in ("service", "action") and isinstance(item, str) and _ENTITY.fullmatch(item):
                # A service type such as light.turn_on is not an entity reference.
                result[key] = item
            else:
                result[key] = mask(item)
        return result

    return mask(data)
