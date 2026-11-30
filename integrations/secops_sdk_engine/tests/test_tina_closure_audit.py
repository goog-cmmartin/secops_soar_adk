"""Unit tests for SyncTinaClosureDashboardWorkflow."""
from datetime import datetime, timezone
import json
import os
import sys
from unittest.mock import MagicMock

_CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "core"))
if _CORE_DIR not in sys.path:
    sys.path.insert(0, _CORE_DIR)

from engine.workflows.tina_closure_audit import (
    SyncTinaClosureDashboardWorkflow,
    _classify_closer,
    _normalize_close_reason,
    _normalize_tina_verdict,
)


def test_normalizers():
    assert _normalize_close_reason("Malicious") == "MALICIOUS"
    assert _normalize_close_reason("Not Malicious") == "NOT_MALICIOUS"
    assert _normalize_close_reason("Maintenance") == "MAINTENANCE"
    assert _normalize_close_reason("") == "UNKNOWN"

    assert _normalize_tina_verdict("TRUE_POSITIVE") == "MALICIOUS"
    assert _normalize_tina_verdict("FALSE_POSITIVE") == "NOT_MALICIOUS"
    assert _normalize_tina_verdict("INCONCLUSIVE") == "INCONCLUSIVE"
    assert _normalize_tina_verdict("") == "NONE"

    assert _classify_closer("Auto-closed by Cymbal AI Case Closure (Gemini Decision 1)", "Siemplify automation") == "AI Case Closure"
    assert _classify_closer("Auto-closed by Cymbal Case Lifecycle Manager at 23h", "Siemplify automation") == "Case Lifecycle Script"


def test_audit_coverage_agreement_and_udm_emit():
    now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
    adapter = MagicMock()
    adapter.project_id = "test-proj"
    adapter.location = "us"
    adapter.customer_id = "00000000-0000-0000-0000-000000000000"

    adapter.list_cases.return_value = {
        "cases": [
            {"name": "projects/p/cases/101", "displayName": "Rule A", "environment": "Cymbal Bank", "stage": "Close", "updateTime": str(now_ms)},
            {"name": "projects/p/cases/102", "displayName": "Rule B", "environment": "Cymbal Bank", "stage": "Close", "updateTime": str(now_ms)},
            {"name": "projects/p/cases/103", "displayName": "Rule C", "environment": "Cymbal Bank", "stage": "Close", "updateTime": str(now_ms)},
            {"name": "projects/p/cases/104", "displayName": "Moved Alert", "environment": "Cymbal Bank", "stage": "Triage", "updateTime": str(now_ms)},
        ]
    }
    adapter.list_investigations.return_value = {
        "investigations": [
            {"status": "STATUS_COMPLETED_SUCCESS", "verdict": "TRUE_POSITIVE", "confidence": "HIGH_CONFIDENCE", "alerts": {"ids": ["de_101"]}, "updateTime": str(now_ms)},
            {"status": "STATUS_COMPLETED_SUCCESS", "verdict": "FALSE_POSITIVE", "confidence": "HIGH_CONFIDENCE", "alerts": {"ids": ["de_102"]}, "updateTime": str(now_ms)},
        ]
    }

    def _wall(cid):
        reason_map = {"101": "Malicious", "102": "Malicious", "103": "Maintenance"}
        return {
            "caseWallRecords": [
                {
                    "activityKind": "CASE_CLOSED",
                    "creatorUserId": "Siemplify automation",
                    "createTime": str(now_ms),
                    "activityDataJson": json.dumps({
                        "comment": "Auto-closed by Cymbal AI Case Closure",
                        "activityDescription": f"Case closed root cause: Other\nReason: {reason_map[cid]}\nComment: test",
                    }),
                }
            ]
        }

    def _alerts(cid):
        return [{"name": f"cases/{cid}/caseAlerts/1", "ticketId": f"de_{cid}", "ruleGenerator": f"rule_{cid}"}]

    adapter.list_case_wall_records.side_effect = _wall
    adapter.list_case_alerts.side_effect = _alerts
    adapter._request.return_value = {}

    wf = SyncTinaClosureDashboardWorkflow(adapter)
    res = wf.execute(
        lookback_hours=24,
        environments="Cymbal Bank",
        emit_udm_events=True,
        sync_dashboard=False,
        workers=1,
    )

    assert res["total_cases"] == 3  # Moved Alert excluded
    assert res["total_alerts"] == 3
    assert res["alert_coverage_pct"] == 66.7
    assert res["case_coverage_pct"] == 66.7
    assert res["evaluable_cases"] == 2  # Maintenance excluded
    assert res["matches"] == 1
    assert res["mismatches"] == 1
    assert res["agreement_pct"] == 50.0
    assert res["maintenance_excluded"] == 1
    assert res["udm_events_emitted"] == 3
    adapter._request.assert_called_once()
