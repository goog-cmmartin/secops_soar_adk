"""Context & Response Agent Integration Readiness & Auto-Gating Workflow.

Verifies which installed SOAR integration instances are genuinely active and working
via live connectivity tests (POST .../integrationInstances/{id}:executeTest), rather
than relying on the static `configured` flag alone.

Classifies every instance as:
  - ACTIVE_HEALTHY     : configured=True and :executeTest returned successful=True
  - CONFIGURED_FAILING : configured=True and :executeTest returned successful=False
  - NO_PING_ACTION     : configured=True, but Ping action is not implemented
  - TEST_ERROR         : :executeTest timed out or raised an API/network error
  - UNCONFIGURED       : configured=False

Computes the per-(integration, environment) `EnvironmentsConfigJson` policy for
`moduleSettings/ContextAgent/properties` so the Context & Response Agent only invokes
verified healthy instances and disables broken/unconfigured integrations.
Runs in dry-run mode by default (apply=False).
"""
from __future__ import annotations

from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import logging
import time
from typing import Any, Dict, List, Optional, Set

from adapters.google_secops import GoogleSecOpsAdapter

logger = logging.getLogger(__name__)


class ContextAgentReadinessWorkflow:
    """Audits SOAR integration readiness via :executeTest and optionally syncs ContextAgent settings."""

    def __init__(self, adapter: GoogleSecOpsAdapter):
        self.adapter = adapter

    def _fetch_all_actions(self) -> Dict[str, Dict[str, Any]]:
        by_integ: Dict[str, Dict[str, Any]] = defaultdict(
            lambda: {"total_actions": 0, "ai_categories": set(), "ai_actions": []}
        )
        token: Optional[str] = None
        while True:
            res = self.adapter.list_all_integration_actions(page_size=1000, page_token=token)
            for act in (res.get("actions") or []) if isinstance(res, dict) else []:
                ig = act.get("integration") or ""
                if not ig:
                    continue
                by_integ[ig]["total_actions"] += 1
                cats = act.get("aiCategories") or []
                if cats:
                    for c in cats:
                        by_integ[ig]["ai_categories"].add(str(c))
                    by_integ[ig]["ai_actions"].append(act.get("displayName") or "")
            token = res.get("nextPageToken") if isinstance(res, dict) else None
            if not token:
                break
        return {
            ig: {
                "total_actions": info["total_actions"],
                "ai_categories": sorted(info["ai_categories"]),
                "ai_action_count": len(info["ai_actions"]),
            }
            for ig, info in by_integ.items()
        }

    def _fetch_all_instances(self) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        token: Optional[str] = None
        while True:
            res = self.adapter.list_all_integration_instances(page_size=1000, page_token=token)
            batch = (res.get("integrationInstances") or []) if isinstance(res, dict) else []
            items.extend(batch)
            token = res.get("nextPageToken") if isinstance(res, dict) else None
            if not token or not batch:
                break
        return items

    def _fetch_all_environments(self) -> List[str]:
        envs: List[str] = []
        token: Optional[str] = None
        while True:
            res = self.adapter.list_soar_environments(page_size=1000, page_token=token)
            batch = (res.get("environments") or []) if isinstance(res, dict) else []
            for e in batch:
                dn = (e.get("displayName") or "").strip()
                if dn and dn not in envs:
                    envs.append(dn)
            token = res.get("nextPageToken") if isinstance(res, dict) else None
            if not token or not batch:
                break
        return sorted(envs)

    def _test_instance(
        self,
        inst: Dict[str, Any],
        actions_map: Dict[str, Dict[str, Any]],
    ) -> Dict[str, Any]:
        integ = inst.get("integrationIdentifier") or ""
        iid = inst.get("identifier") or ""
        name = inst.get("displayName") or ""
        env = inst.get("environment") or ""
        configured = bool(inst.get("configured"))
        sys_def = bool(inst.get("systemDefault"))
        ai_info = actions_map.get(integ, {"total_actions": 0, "ai_categories": [], "ai_action_count": 0})

        row: Dict[str, Any] = {
            "integration": integ,
            "instance_id": iid,
            "display_name": name,
            "environment": env,
            "configured": configured,
            "system_default": sys_def,
            "total_actions": ai_info["total_actions"],
            "ai_categories": ai_info["ai_categories"],
            "ai_action_count": ai_info["ai_action_count"],
            "status": "UNCONFIGURED",
            "message": "",
        }
        if not configured:
            return row

        for attempt in range(4):
            try:
                res = self.adapter.test_integration_instance(integ, iid)
                ok = bool(res.get("successful")) if isinstance(res, dict) else False
                msg = str((res.get("message") if isinstance(res, dict) else "") or "").strip().replace("\n", " ")[:220]
                if ok:
                    row["status"] = "ACTIVE_HEALTHY"
                elif "ping action is not implemented" in msg.lower():
                    row["status"] = "NO_PING_ACTION"
                else:
                    row["status"] = "CONFIGURED_FAILING"
                row["message"] = msg
                return row
            except Exception as exc:
                err_s = str(exc).replace("\n", " ")
                if any(k in err_s for k in ("429", "RESOURCE_EXHAUSTED", "500", "502", "503", "timed out")) and attempt < 3:
                    time.sleep(2.0 * (2 ** attempt))
                    continue
                row["status"] = "TEST_ERROR"
                row["message"] = err_s[:220]
                return row
        return row

    @staticmethod
    def _pick_healthy_instance(
        healthy_instances: List[Dict[str, Any]],
        env: str,
        include_system_default: bool,
    ) -> Optional[Dict[str, Any]]:
        """Prefers exact-env non-default > wildcard non-default > exact-env default > wildcard default."""
        tiers = [
            (env, False),
            ("*", False),
        ]
        if include_system_default:
            tiers.extend([(env, True), ("*", True)])
        for target_env, is_def in tiers:
            for inst in healthy_instances:
                if inst["environment"] == target_env and bool(inst["system_default"]) == is_def:
                    return inst
        return None

    def execute(
        self,
        environments: str = "*",
        apply: bool = False,
        ai_only: bool = True,
        enable_remediation_for_healthy: bool = True,
        include_system_default: bool = True,
        workers: int = 4,
    ) -> Dict[str, Any]:
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        actions_map = self._fetch_all_actions()
        instances = self._fetch_all_instances()
        all_envs = self._fetch_all_environments()

        env_filter = {e.strip() for e in (environments or "*").split(",") if e.strip()} or {"*"}
        target_envs = all_envs if "*" in env_filter else [e for e in all_envs if e in env_filter]

        # Fetch current ContextAgent settings
        current_props_raw = self.adapter.get_context_agent_settings()
        current_props = {
            (p.get("displayName") or str(p.get("name", "")).split("/")[-1]): p.get("value", "")
            for p in (current_props_raw.get("moduleSettingsProperties") or [])
        }
        try:
            current_env_cfg: Dict[str, Dict[str, Any]] = json.loads(
                current_props.get("EnvironmentsConfigJson") or "{}"
            )
        except Exception:
            current_env_cfg = {}

        # Run live :executeTest across all configured instances
        tested: List[Dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futs = [pool.submit(self._test_instance, inst, actions_map) for inst in instances]
            for fut in as_completed(futs):
                tested.append(fut.result())
        tested.sort(key=lambda r: (r["status"], r["integration"], r["environment"]))

        status_counts = Counter(r["status"] for r in tested)
        healthy_by_integ: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        test_error_by_integ: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for r in tested:
            if r["status"] == "ACTIVE_HEALTHY":
                healthy_by_integ[r["integration"]].append(r)
            elif r["status"] == "TEST_ERROR":
                test_error_by_integ[r["integration"]].append(r)

        # Determine which integrations to include in EnvironmentsConfigJson
        managed_integrations: Set[str] = set(current_env_cfg.keys())
        for ig, info in actions_map.items():
            if not ai_only or info["ai_categories"]:
                managed_integrations.add(ig)

        # Build proposed EnvironmentsConfigJson (preserving non-target environments verbatim)
        proposed_env_cfg: Dict[str, Dict[str, Any]] = {
            ig: dict(env_map) for ig, env_map in current_env_cfg.items()
        }

        changes: List[Dict[str, Any]] = []
        enabled_integrations: List[str] = []
        disabled_integrations: List[str] = []
        preserved_on_test_error: List[str] = []

        for ig in sorted(managed_integrations):
            ai_cats = actions_map.get(ig, {}).get("ai_categories", [])
            has_remediation = "Remediation" in ai_cats
            ig_healthy = healthy_by_integ.get(ig, [])
            ig_errors = test_error_by_integ.get(ig, [])
            if ig not in proposed_env_cfg:
                proposed_env_cfg[ig] = {}

            any_enabled_for_ig = False
            any_preserved_for_ig = False
            for env in target_envs:
                chosen = self._pick_healthy_instance(ig_healthy, env, include_system_default)
                prev_entry = proposed_env_cfg[ig].get(env)
                if chosen is not None:
                    any_enabled_for_ig = True
                    desired_entry = {
                        "selectedInstance": chosen["instance_id"],
                        "automaticSelection": False,
                        "executionEnable": True,
                        "remediationExecutionEnable": bool(has_remediation and enable_remediation_for_healthy),
                    }
                elif ig_errors and prev_entry and prev_entry.get("executionEnable"):
                    # Fail-safe: never disable an already-enabled integration on a transient TEST_ERROR
                    any_enabled_for_ig = True
                    any_preserved_for_ig = True
                    desired_entry = prev_entry
                else:
                    desired_entry = {
                        "selectedInstance": None,
                        "automaticSelection": False,
                        "executionEnable": False,
                        "remediationExecutionEnable": False,
                    }

                if prev_entry != desired_entry:
                    changes.append(
                        {
                            "integration": ig,
                            "environment": env,
                            "previous": prev_entry,
                            "proposed": desired_entry,
                            "selected_instance_name": chosen["display_name"] if chosen else None,
                        }
                    )
                proposed_env_cfg[ig][env] = desired_entry

            if any_preserved_for_ig:
                preserved_on_test_error.append(ig)
            if any_enabled_for_ig:
                enabled_integrations.append(ig)
            else:
                disabled_integrations.append(ig)

        applied = False
        apply_response: Optional[Dict[str, Any]] = None
        if apply and changes:
            apply_response = self.adapter.update_context_agent_settings(
                [
                    {
                        "name": "EnvironmentsConfigJson",
                        "value": json.dumps(proposed_env_cfg, separators=(",", ":")),
                    }
                ]
            )
            applied = True

        return {
            "status": "APPLIED" if applied else ("DRY_RUN" if not apply else "NO_CHANGES"),
            "checked_at_utc": now_str,
            "context_agent_enabled": current_props.get("Enabled"),
            "target_environments": target_envs,
            "total_instances": len(tested),
            "status_counts": dict(status_counts),
            "managed_integrations_count": len(managed_integrations),
            "enabled_integrations": enabled_integrations,
            "disabled_integrations": disabled_integrations,
            "preserved_on_test_error": preserved_on_test_error,
            "changes_count": len(changes),
            "changes_sample": changes[:25],
            "instances": tested,
            "applied": applied,
            "apply_response": apply_response,
        }
