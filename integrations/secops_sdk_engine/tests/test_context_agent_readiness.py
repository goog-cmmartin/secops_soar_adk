"""Unit tests for ContextAgentReadinessWorkflow."""
import json
import os
import sys
from unittest.mock import MagicMock

_CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "core"))
if _CORE_DIR not in sys.path:
    sys.path.insert(0, _CORE_DIR)

from engine.workflows.context_agent_readiness import ContextAgentReadinessWorkflow


def test_readiness_gating_dry_run_and_apply():
    adapter = MagicMock()
    adapter.list_all_integration_actions.return_value = {
        "actions": [
            {"integration": "GoogleChronicle", "displayName": "Enrich", "aiCategories": ["Enrichment", "Remediation"]},
            {"integration": "CrowdStrikeFalcon", "displayName": "Contain", "aiCategories": ["Remediation"]},
            {"integration": "HTTP", "displayName": "Get", "aiCategories": []},
        ]
    }
    adapter.list_all_integration_instances.return_value = {
        "integrationInstances": [
            {"integrationIdentifier": "GoogleChronicle", "identifier": "gc-1", "displayName": "GC_1", "environment": "*", "configured": True, "systemDefault": False},
            {"integrationIdentifier": "CrowdStrikeFalcon", "identifier": "cs-1", "displayName": "CS_1", "environment": "*", "configured": True, "systemDefault": False},
            {"integrationIdentifier": "HTTP", "identifier": "http-1", "displayName": "HTTP_1", "environment": "*", "configured": True, "systemDefault": False},
        ]
    }
    adapter.list_soar_environments.return_value = {
        "environments": [{"displayName": "Cymbal Bank"}, {"displayName": "Demoverse"}]
    }
    adapter.get_context_agent_settings.return_value = {
        "moduleSettingsProperties": [
            {"displayName": "Enabled", "value": "true"},
            {"displayName": "EnvironmentsConfigJson", "value": json.dumps({"CrowdStrikeFalcon": {"Demoverse": {"selectedInstance": None, "automaticSelection": True, "executionEnable": True, "remediationExecutionEnable": True}}})},
        ]
    }

    def _test(integ, iid):
        if integ == "GoogleChronicle":
            return {"successful": True, "message": "OK"}
        if integ == "HTTP":
            return {"successful": False, "message": "Ping action is not implemented."}
        return {"successful": False, "message": "Client API Secret was empty"}

    adapter.test_integration_instance.side_effect = _test
    adapter.update_context_agent_settings.return_value = {"moduleSettingsProperties": []}

    wf = ContextAgentReadinessWorkflow(adapter)
    # 1. Dry-run scoped strictly to Cymbal Bank
    res = wf.execute(environments="Cymbal Bank", apply=False, workers=1)
    assert res["status"] == "DRY_RUN"
    assert res["status_counts"] == {"ACTIVE_HEALTHY": 1, "CONFIGURED_FAILING": 1, "NO_PING_ACTION": 1}
    assert res["enabled_integrations"] == ["GoogleChronicle"]
    assert res["disabled_integrations"] == ["CrowdStrikeFalcon"]
    assert res["changes_count"] == 2
    adapter.update_context_agent_settings.assert_not_called()

    # 2. Apply mode preserves Demoverse untouched while gating Cymbal Bank
    res2 = wf.execute(environments="Cymbal Bank", apply=True, workers=1)
    assert res2["status"] == "APPLIED"
    adapter.update_context_agent_settings.assert_called_once()
    sent_props = adapter.update_context_agent_settings.call_args[0][0]
    cfg = json.loads(sent_props[0]["value"])
    assert cfg["GoogleChronicle"]["Cymbal Bank"]["executionEnable"] is True
    assert cfg["GoogleChronicle"]["Cymbal Bank"]["selectedInstance"] == "gc-1"
    assert cfg["CrowdStrikeFalcon"]["Cymbal Bank"]["executionEnable"] is False
    assert cfg["CrowdStrikeFalcon"]["Demoverse"]["executionEnable"] is True  # untouched!


def test_transient_test_error_preserves_enabled_integration():
    adapter = MagicMock()
    adapter.list_all_integration_actions.return_value = {
        "actions": [{"integration": "GoogleChronicle", "displayName": "Enrich", "aiCategories": ["Enrichment"]}]
    }
    adapter.list_all_integration_instances.return_value = {
        "integrationInstances": [
            {"integrationIdentifier": "GoogleChronicle", "identifier": "gc-1", "displayName": "GC_1", "environment": "*", "configured": True, "systemDefault": False},
        ]
    }
    adapter.list_soar_environments.return_value = {"environments": [{"displayName": "Cymbal Bank"}]}
    adapter.get_context_agent_settings.return_value = {
        "moduleSettingsProperties": [
            {"displayName": "Enabled", "value": "true"},
            {"displayName": "EnvironmentsConfigJson", "value": json.dumps({"GoogleChronicle": {"Cymbal Bank": {"selectedInstance": "gc-1", "automaticSelection": False, "executionEnable": True, "remediationExecutionEnable": False}}})},
        ]
    }
    adapter.test_integration_instance.side_effect = RuntimeError("transient network error")

    wf = ContextAgentReadinessWorkflow(adapter)
    res = wf.execute(environments="Cymbal Bank", apply=True, workers=1)
    assert res["status"] == "NO_CHANGES"
    assert res["preserved_on_test_error"] == ["GoogleChronicle"]
    assert res["enabled_integrations"] == ["GoogleChronicle"]
    adapter.update_context_agent_settings.assert_not_called()
