"""No live HA state or services."""

import pytest

from custom_components.home3d.automation_helpers import mask_result, requires_approval, sensitive_actions


@pytest.mark.parametrize("action", [
    {"service": "alarm_control_panel.alarm_disarm"}, {"action": "alarm_control_panel.alarm_arm_home"},
    {"service": "lock.unlock"}, {"action": "lock.open"}, {"service": "cover.open_cover"},
    {"action": "homeassistant.restart"}, {"service": "homeassistant.stop"},
    {"action": "shell_command.test"}, {"service": "python_script.test"},
    {"type": "open", "domain": "cover"}, {"action": "{{ service }}"},
    {"use_blueprint": {}}, {"entities": {"lock.front": "unlocked"}},
])
def test_nested_sensitive_actions(action):
    config = {"actions": [{"choose": [{"sequence": [{"parallel": [action]}]}]}]}
    assert requires_approval("automation.save", config)


def test_unresolved_run_fails_closed():
    assert requires_approval("script.run", {})
    assert not requires_approval("script.save", {"sequence": [{"action": "light.turn_on"}]})


def test_masks_hidden_records_keys_templates_and_secrets_without_filtering_items():
    private = {"entity_id": "sensor.private", "state": 987, "attributes": {"friendly_name": "Bedroom"}}
    data = {"items": [{"id": "one", "config": {"entities": {"sensor.private": private}}},
                      {"id": "two", "trace": [private, {"entity_id": "light.hall", "state": "on"},
                                            "{{ states('sensor.private') }}", {"code": "1234"}]}]}
    result = mask_result(data, {"light.hall"})
    assert [row["id"] for row in result["items"]] == ["one", "two"]
    assert result["items"][1]["trace"][1] == {"entity_id": "light.hall", "state": "on"}
    assert all(token not in str(result) for token in ("sensor.private", "987", "Bedroom", "1234"))
    assert private["state"] == 987


def test_mask_nested_target_and_names_keeps_item_identity():
    data = {
        "entity_id": "automation.welcome",
        "config": {
            "alias": "Welcome to the Secret Room",
            "action": {"target": {"entity_id": ["lock.private"]}, "data": {"state": "unlocked"}},
        },
        "trace": [{"name": "SECRET ROOM"}],
    }
    masked = mask_result(data, set(), frozenset({"Secret Room"}))
    assert masked["entity_id"] == "automation.welcome"
    assert masked["config"]["action"] == {"target": "[redacted]"}
    assert "secret room" not in str(masked).lower()


def test_nested_target_siblings_keys_and_manager_secrets():
    data = {
        "actions": [
            {"action": "light.turn_on", "target": {"entity_id": "light.hall"}},
            {"data": {"entity_id": "light.private"}, "attributes": {"state": "classified"}},
            {"device_id": "abc123", "state": "classified"},
            {"target": {"entity_id": ["light.hall", "light.private"]}, "brightness": 187},
        ],
        "Bedroom": "classified",
        "alarm": {"code": "1234", "api_token": "4567"},
    }
    public = mask_result(data, {"light.hall"}, frozenset({"Bedroom", "abc123"}))
    assert public["actions"][0] == data["actions"][0]
    assert not any(v in str(public) for v in ("classified", "Bedroom", "187", "abc123", "1234", "4567"))
    manager = mask_result(data, None)
    assert manager["actions"] == data["actions"]
    assert manager["alarm"] == {"code": "[redacted]", "api_token": "[redacted]"}


def test_blueprint_inputs_and_free_form_state_records_are_not_side_channels():
    config = {
        "use_blueprint": {
            "path": "homeassistant/motion_light.yaml",
            "input": {"motion_sensor": "binary_sensor.private", "expected": "classified"},
        },
        "variables": [
            {"subject": "binary_sensor.private", "attributes": {"kind": "classified"}},
            {"name": "Secret room", "state": "classified"},
        ],
    }
    masked = mask_result(config, set(), frozenset({"Secret room"}))
    assert "classified" not in str(masked)
    assert "binary_sensor.private" not in str(masked)
    assert masked["use_blueprint"]["path"] == "homeassistant/motion_light.yaml"


def test_nested_device_and_indirect_actions_listed_once_without_values():
    nested = {"action": {"repeat": {"while": [], "sequence": [{
        "choose": [{"conditions": [], "sequence": [
            {"domain": "cover", "type": "set_tilt_position", "position": 90},
            {"domain": "cover", "type": "open_tilt"},
            {"domain": "alarm_control_panel", "type": "arm_home", "code": "6543"},
        ]}],
        "default": [{"parallel": [{"sequence": [
            {"action": "remote.send_command", "data": {"command": "private"}},
            {"service": "switch.turn_on", "target": {"entity_id": "switch.gate"}},
            {"domain": "switch", "type": "turn_on"},
            {"service_template": "{{ chosen }}"},
        ]}]}],
    }]}}}
    assert sensitive_actions(nested) == [
        "alarm_control_panel.arm_home", "cover.open_tilt", "cover.set_tilt_position",
        "remote.send_command", "service_template", "switch.turn_on",
    ]


def test_redacted_actions_cannot_be_duplicated_retargeted_or_used_as_event_payload():
    from custom_components.home3d.automation_write import _restore
    from custom_components.home3d.signing import SignatureError

    original = {"action": [{"service": "alarm_control_panel.alarm_disarm", "data": {"code": "7149"}}]}
    step = mask_result(original, None)["action"][0]
    for actions in (
        [step, {"sequence": [step.copy()]}],
        [{"if": "{{ true }}", "then": [step | {"target": {"entity_id": "alarm_control_panel.other"}}]}],
        [{"event": "public", "event_data": {"sequence": [step]}}],
    ):
        with pytest.raises(SignatureError):
            _restore({"action": actions}, original)


def test_script_field_and_scene_projection():
    config = {
        "fields": {
            "source": {"default": "light.private", "example": "classified"},
            "duration": {"default": 10},
        },
        "entities": {"light.private": {"state": "on", "brightness": 173}, "light.hall": "off"},
    }
    masked = mask_result(config, {"light.hall"})
    assert masked["fields"] == {"source": "[redacted]", "duration": {"default": 10}}
    assert masked["entities"] == {"[redacted]": "[redacted]", "light.hall": "off"}
    assert mask_result(config, None) == config
