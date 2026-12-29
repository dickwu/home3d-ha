"""No live HA state or services."""

import pytest

from custom_components.home3d.automation_helpers import mask_result, requires_approval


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
