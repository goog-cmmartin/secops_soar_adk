"""
SecOpsSDKEngineManager.py - Manager layer for Google SecOps SDK Engine SOAR Integration.

Completely decoupled from SOAR SDK following the Siemplify / Chronicle Manager Pattern.
Provides high-performance, deterministic SIEM/SOAR correlation, silent non-alerting
detection discovery, entity investigation, and native case evidence attachment.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import threading
import types
from typing import Any, Dict, List, Optional, Union

# Set up virtual namespace shims for flattened SOAR execution environment
def _setup_secops_shims():
    cur_dir = os.path.dirname(os.path.abspath(__file__))
    core_dir = os.path.join(os.path.dirname(cur_dir), "core")
    
    if os.path.isdir(os.path.join(cur_dir, "engine")):
        engine_path = [os.path.join(cur_dir, "engine")]
        wf_path = [os.path.join(cur_dir, "engine", "workflows")]
        adapters_path = [os.path.join(cur_dir, "adapters")]
    elif os.path.isdir(core_dir) and os.path.isdir(os.path.join(core_dir, "engine")):
        engine_path = [os.path.join(core_dir, "engine")]
        wf_path = [os.path.join(core_dir, "engine", "workflows")]
        adapters_path = [os.path.join(core_dir, "adapters")]
    else:
        engine_path = [cur_dir]
        wf_path = [cur_dir]
        adapters_path = [cur_dir]

    if "engine" not in sys.modules:
        mod = types.ModuleType("engine")
        mod.__path__ = engine_path
        sys.modules["engine"] = mod
    else:
        sys.modules["engine"].__path__ = engine_path

    if "engine.workflows" not in sys.modules:
        mod_wf = types.ModuleType("engine.workflows")
        mod_wf.__path__ = wf_path
        sys.modules["engine.workflows"] = mod_wf
        setattr(sys.modules["engine"], "workflows", mod_wf)
    else:
        sys.modules["engine.workflows"].__path__ = wf_path

    if "adapters" not in sys.modules:
        mod_ad = types.ModuleType("adapters")
        mod_ad.__path__ = adapters_path
        sys.modules["adapters"] = mod_ad
    else:
        sys.modules["adapters"].__path__ = adapters_path
_setup_secops_shims()

import google.auth
from google.auth import impersonated_credentials
from google.auth.transport.requests import Request
from google.oauth2 import service_account

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from engine.auth import AUTH_SCOPES, CredentialProvider
from engine.config import SecOpsConfig
from adapters.google_secops import GoogleSecOpsAdapter
from engine.workflows.case_actions import (
    CreateCaseAlertRecommendationWorkflow,
    GetOrCreateCaseSummaryWorkflow,
)
from engine.workflows.case_attack_graph import (
    BuildKillChainTimelineWorkflow,
    MapEntityBlastRadiusWorkflow,
)
from engine.workflows.case_evidence import AttachCaseEvidenceWorkflow, DetachCaseEvidenceWorkflow
from engine.workflows.case_grouping import GroupCasesByEntityWorkflow
from engine.workflows.case_investigation import InvestigateCaseWorkflow
from engine.workflows.case_list import ListCasesWorkflow
from engine.workflows.context_agent_readiness import ContextAgentReadinessWorkflow
from engine.workflows.correlate_silent_detections import CorrelateSilentDetectionsWorkflow
from engine.workflows.detection_tuning import (
    AutonomousCaseDetectionTuningWorkflow,
    SyncDetectionTuningDashboardWorkflow,
)
from engine.workflows.homepage_dashboard import SyncSecOpsHomepageDashboardWorkflow
from engine.workflows.related_cases_by_entity import RelatedCasesByEntityWorkflow
from engine.workflows.search_udm import SearchUDMWorkflow
from engine.workflows.tina_closure_audit import SyncTinaClosureDashboardWorkflow

logger_default = logging.getLogger("SecOpsSDKEngineManager")


class SafeLogger:
    """
    Wrapper for SiemplifyLogger and standard logging.Logger.
    Ensures that .warning(), .error(), .info(), and .debug() never fail
    due to missing methods on Siemplify's logger interface.
    """
    def __init__(self, logger: Any):
        self._logger = logger

    def info(self, msg: str, *args, **kwargs) -> None:
        if hasattr(self._logger, "info"):
            self._logger.info(msg, *args, **kwargs)
        elif hasattr(self._logger, "log"):
            self._logger.log(msg, *args, **kwargs)

    def error(self, msg: str, *args, **kwargs) -> None:
        if hasattr(self._logger, "error"):
            self._logger.error(msg, *args, **kwargs)
        elif hasattr(self._logger, "info"):
            self._logger.info(f"ERROR: {msg}")

    def warning(self, msg: str, *args, **kwargs) -> None:
        if hasattr(self._logger, "warning"):
            self._logger.warning(msg, *args, **kwargs)
        elif hasattr(self._logger, "warn"):
            self._logger.warn(msg, *args, **kwargs)
        elif hasattr(self._logger, "info"):
            self._logger.info(f"WARNING: {msg}")

    def debug(self, msg: str, *args, **kwargs) -> None:
        if hasattr(self._logger, "debug"):
            self._logger.debug(msg, *args, **kwargs)
        elif hasattr(self._logger, "info"):
            self._logger.info(f"DEBUG: {msg}")


class SecOpsSDKCredentialProvider(CredentialProvider):
    """
    CredentialProvider that integrates with SOAR parameter resolution:
    - Priority 1: Workload Identity Federation (WIF) / Service Account Impersonation
    - Priority 2: Service Account JSON private key
    - Priority 3: Application Default Credentials (ADC) / Environment
    """
    def __init__(
        self,
        service_account_json: Optional[Union[str, Dict[str, Any]]] = None,
        workload_identity_email: Optional[str] = None,
        project_id: Optional[str] = None,
        logger: Optional[SafeLogger] = None,
    ):
        super().__init__()
        self.service_account_json = service_account_json
        self.workload_identity_email = workload_identity_email
        self.project_id = project_id
        self.logger = logger or SafeLogger(logging.getLogger("SecOpsSDKCredentialProvider"))
        self._resolved_creds = None
        self._creds_lock = threading.Lock()

    def _get_credentials_object(self) -> Any:
        with self._creds_lock:
            if self._resolved_creds is not None:
                return self._resolved_creds

            scopes = list(AUTH_SCOPES)

            # 1. Workload Identity Federation (Keyless)
            if self.workload_identity_email and str(self.workload_identity_email).strip():
                target_email = str(self.workload_identity_email).strip()
                try:
                    from TIPCommon.rest.auth import build_credentials_from_sa
                    self._resolved_creds = build_credentials_from_sa(
                        target_principal=target_email,
                        scopes=scopes,
                        quota_project_id=self.project_id,
                    )
                    self.logger.info(
                        f"Successfully established Workload Identity credentials for {target_email} via TIPCommon."
                    )
                    return self._resolved_creds
                except (ImportError, Exception) as e:
                    self.logger.info(
                        f"TIPCommon not available ({e}); falling back to standard google.auth impersonation."
                    )

                try:
                    source_creds, _ = google.auth.default(scopes=scopes)
                    impersonated = impersonated_credentials.Credentials(
                        source_credentials=source_creds,
                        target_principal=target_email,
                        target_scopes=scopes,
                        lifetime=3600,
                        quota_project_id=self.project_id,
                    )
                    req = Request()
                    impersonated.refresh(req)
                    self._resolved_creds = impersonated
                    self.logger.info(
                        f"Successfully generated impersonated Workload Identity credentials for {target_email}"
                    )
                    return self._resolved_creds
                except Exception as e:
                    self.logger.warning(
                        f"Workload Identity token generation for '{target_email}' raised: {e}. Falling back to Service Account / ADC."
                    )

            # 2. Service Account JSON Key
            if self.service_account_json and str(self.service_account_json).strip() not in ("", "{}"):
                try:
                    if isinstance(self.service_account_json, str):
                        info = json.loads(self.service_account_json)
                    else:
                        info = self.service_account_json
                    self._resolved_creds = service_account.Credentials.from_service_account_info(
                        info, scopes=scopes
                    )
                    self.logger.info("Successfully loaded credentials from Service Account JSON.")
                    return self._resolved_creds
                except Exception as e:
                    self.logger.warning(
                        f"Failed to load Service Account JSON credentials: {e}. Falling back to ADC."
                    )

            # 3. Fallback to default google-auth ADC
            try:
                creds, _ = google.auth.default(scopes=scopes)
                req = Request()
                if not creds.valid or not creds.token:
                    creds.refresh(req)
                self._resolved_creds = creds
                self.logger.info("Loaded credentials via Application Default Credentials (ADC).")
                return self._resolved_creds
            except Exception as e:
                self.logger.warning(f"Could not load Application Default Credentials: {e}")
                raise RuntimeError(
                    f"Authentication failed: Unable to acquire credentials via Workload Identity, Service Account JSON, or ADC: {e}"
                )

    def get_token(self) -> str:
        creds = self._get_credentials_object()
        req = Request()
        if not creds.valid or not creds.token:
            creds.refresh(req)
        return str(creds.token)


class SecOpsSDKEngineManager:
    """
    High-level manager orchestrating SecOps SDK workflows inside SOAR actions.
    """
    def __init__(
        self,
        customer_id: str,
        project_id: Optional[str] = None,
        region: str = "us",
        service_account_json: Optional[Union[str, Dict[str, Any]]] = None,
        workload_identity_email: Optional[str] = None,
        verify_ssl: bool = True,
        logger: Any = None,
    ):
        self.logger = SafeLogger(logger or logger_default)
        self.customer_id = str(customer_id or "").strip()
        self.region = str(region or "us").strip().lower()
        self.service_account_json = (
            service_account_json if service_account_json and str(service_account_json).strip() else None
        )
        self.workload_identity_email = (
            str(workload_identity_email).strip() if workload_identity_email and str(workload_identity_email).strip() else None
        )
        self.project_id = str(project_id).strip() if project_id and str(project_id).strip() else None

        # Auto-infer project_id if missing
        if not self.project_id and self.workload_identity_email and "@" in self.workload_identity_email:
            domain = self.workload_identity_email.split("@")[1]
            if ".iam.gserviceaccount.com" in domain:
                self.project_id = domain.replace(".iam.gserviceaccount.com", "")

        if not self.project_id and self.service_account_json:
            try:
                sa_data = (
                    json.loads(self.service_account_json)
                    if isinstance(self.service_account_json, str)
                    else self.service_account_json
                )
                self.project_id = sa_data.get("project_id")
            except Exception:
                pass

        if not self.project_id:
            self.project_id = os.environ.get("GCP_PROJECT_ID") or os.environ.get("GOOGLE_CLOUD_PROJECT")

        if not self.customer_id:
            self.customer_id = os.environ.get("SECOPS_CUSTOMER_ID") or ""

        if not self.customer_id or not self.project_id:
            missing = []
            if not self.customer_id:
                missing.append("SecOps Customer ID")
            if not self.project_id:
                missing.append("GCP Project ID")
            raise ValueError(
                f"Missing required SOAR Integration configuration parameter(s): {', '.join(missing)}. "
                "Please configure them in the SecOps SDK Engine integration instance settings."
            )

        self.api_base = f"https://{self.region}-chronicle.googleapis.com"
        self.project_number = os.environ.get("SECOPS_PROJECT_NUMBER") or self.project_id
        self.config = SecOpsConfig(
            project_id=self.project_id,
            customer_id=self.customer_id,
            project_number=self.project_number,
            location=self.region,
            api_base=self.api_base,
        )

        self.credential_provider = SecOpsSDKCredentialProvider(
            service_account_json=self.service_account_json,
            workload_identity_email=self.workload_identity_email,
            project_id=self.project_id,
            logger=self.logger,
        )

        self.adapter = GoogleSecOpsAdapter(
            config=self.config,
            credential_provider=self.credential_provider,
        )
        self.engine = self.adapter

        self.correlate_workflow = CorrelateSilentDetectionsWorkflow(adapter=self.adapter)
        self.related_cases_workflow = RelatedCasesByEntityWorkflow(adapter=self.adapter)
        self.attach_workflow = AttachCaseEvidenceWorkflow(adapter=self.adapter)
        self.investigate_workflow = InvestigateCaseWorkflow(adapter=self.adapter)
        self.list_cases_workflow = ListCasesWorkflow(adapter=self.adapter)
        self.case_summary_workflow = GetOrCreateCaseSummaryWorkflow(adapter=self.adapter)
        self.alert_recommendation_workflow = CreateCaseAlertRecommendationWorkflow(adapter=self.adapter)
        self.homepage_dashboard_workflow = SyncSecOpsHomepageDashboardWorkflow(adapter=self.adapter)
        self.case_grouping_workflow = GroupCasesByEntityWorkflow(adapter=self.adapter)
        self.detection_tuning_workflow = AutonomousCaseDetectionTuningWorkflow(adapter=self.adapter)
        self.tuning_dashboard_workflow = SyncDetectionTuningDashboardWorkflow(adapter=self.adapter)
        self.tina_closure_dashboard_workflow = SyncTinaClosureDashboardWorkflow(adapter=self.adapter)
        self.context_agent_readiness_workflow = ContextAgentReadinessWorkflow(adapter=self.adapter)
        self.blast_radius_workflow = MapEntityBlastRadiusWorkflow(adapter=self.adapter)
        self.kill_chain_workflow = BuildKillChainTimelineWorkflow(adapter=self.adapter)

    def test_connection(self) -> Dict[str, Any]:
        """
        Validates API authentication and performs live handshake with Google SecOps.
        """
        token = self.credential_provider.get_token()
        if not token:
            raise RuntimeError("Failed to obtain OAuth2 access token for Google SecOps.")

        cases = self.adapter.list_cases(page_size=1)
        total_found = len(cases.cases) if hasattr(cases, "cases") else 0
        self.logger.info(f"Handshake confirmed. Connected to customer {self.customer_id} in {self.region}.")
        return {
            "status": "connected",
            "customer_id": self.customer_id,
            "project_id": self.project_id,
            "region": self.region,
            "api_base": self.api_base,
            "cases_accessible": total_found,
        }

    def correlate_silent_detections(
        self,
        case_id: Union[str, int],
        lookback_hours: int = 48,
        attach_to_case: bool = False,
        attach_entities: bool = True,
        post_wall_comment: bool = True,
        entity_filter: Optional[List[str]] = None,
        entity_filter_mode: str = "AUTO",
        max_events: int = 1000,
        correlate_detections: bool = True,
        correlate_udm_events: bool = False,
        attach_udm_events: bool = False,
        extract_entities_from_events: bool = False,
        alert_vendor_filter: Optional[str] = "Google Chronicle",
        max_entities_to_attach: int = 5,
    ) -> Any:
        """
        Executes CorrelateSilentDetectionsWorkflow.
        """
        return self.correlate_workflow.execute(
            case_id=case_id,
            lookback_hours=lookback_hours,
            attach_to_case=attach_to_case,
            attach_entities=attach_entities,
            post_wall_comment=post_wall_comment,
            entity_filter=entity_filter,
            entity_filter_mode=entity_filter_mode,
            max_events=max_events,
            correlate_detections=correlate_detections,
            correlate_udm_events=correlate_udm_events,
            attach_udm_events=attach_udm_events,
            extract_entities_from_events=extract_entities_from_events,
            alert_vendor_filter=alert_vendor_filter,
            max_entities_to_attach=max_entities_to_attach,
        )

    def add_case_alert_entity(
        self,
        case_id: Union[str, int],
        case_alert_id: Union[str, int],
        identifier: str,
        entity_type: str = "IP",
    ) -> Dict[str, Any]:
        """Manually attaches an involved entity to a specific case alert."""
        return self.adapter.add_case_alert_entity(
            case_id=str(case_id),
            case_alert_id=str(case_alert_id),
            identifier=identifier,
            entity_type=entity_type,
        )

    def search_unique_entities(
        self,
        filter_expr: Optional[str] = None,
        page_size: int = 50,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Searches unique entities across the SecOps instance."""
        return self.adapter.search_unique_entities(
            filter_expr=filter_expr,
            page_size=page_size,
            page_token=page_token,
        )

    def related_cases_by_entity(
        self,
        case_id: Union[str, int],
        lookback_days: int = 90,
        case_status_scope: str = "ALL",
        min_shared_entities: int = 1,
        max_related_cases: int = 50,
        max_entities_to_search: int = 25,
        include_threat_actors: bool = False,
        entity_filter: Optional[List[str]] = None,
        entity_filter_mode: str = "AUTO",
        post_wall_comment: bool = False,
        secops_ui_base_url: str = "",
    ) -> Any:
        """Executes RelatedCasesByEntityWorkflow to find active and historical cases sharing entities."""
        return self.related_cases_workflow.execute(
            case_id=case_id,
            lookback_days=lookback_days,
            case_status_scope=case_status_scope,
            min_shared_entities=min_shared_entities,
            max_related_cases=max_related_cases,
            max_entities_to_search=max_entities_to_search,
            include_threat_actors=include_threat_actors,
            entity_filter=entity_filter,
            entity_filter_mode=entity_filter_mode,
            post_wall_comment=post_wall_comment,
            secops_ui_base_url=secops_ui_base_url,
        )

    def prewarm_case_summaries(
        self,
        lookback_minutes: int = 60,
        max_cases: int = 25,
        priorities: Optional[List[str]] = None,
        environments: Optional[List[str]] = None,
        include_alert_recommendations: bool = False,
        processed_case_ids: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Polls for recently created open SOAR cases and initiates the Gemini AI Case Triage Summary
        (:getOrCreateCaseSummary) in advance so the summary is pre-computed and cached in the GUI
        before an analyst opens the case. Optionally also initiates Alert-level Gemini recommendations.
        """
        max_cases = max(1, min(200, int(max_cases or 25)))
        lookback_minutes = int(lookback_minutes if lookback_minutes is not None else 60)
        already_processed = set(str(cid).strip() for cid in (processed_case_ids or []) if str(cid).strip())

        batch = self.list_cases_workflow.execute(
            status="OPENED",
            priorities=priorities if priorities else None,
            environments=environments if environments else None,
            order_by="createTime desc",
            max_results=max_cases,
            page_size=min(max_cases, 100),
        )

        now_utc = datetime.now(timezone.utc)
        cutoff_time = (
            now_utc - timedelta(minutes=lookback_minutes)
            if lookback_minutes > 0
            else None
        )

        candidate_cases = []
        skipped_already_processed = 0
        skipped_outside_window = 0

        for item in batch.cases:
            cid = str(item.case_id).strip()
            if not cid:
                continue
            if cid in already_processed:
                skipped_already_processed += 1
                continue
            if cutoff_time is not None:
                ref_time = item.create_time or item.update_time
                if ref_time is not None and ref_time < cutoff_time:
                    skipped_outside_window += 1
                    continue
            candidate_cases.append(item)

        self.logger.info(
            f"Discovered {len(batch.cases)} open cases (candidates={len(candidate_cases)}, "
            f"skipped_already_processed={skipped_already_processed}, "
            f"skipped_outside_window={skipped_outside_window})."
        )

        case_details: List[Dict[str, Any]] = []
        newly_processed_ids: List[str] = []
        already_cached_count = 0
        initiated_in_progress_count = 0
        error_count = 0
        alert_recs_triggered = 0

        def _trigger_for_case(case_item: Any) -> Dict[str, Any]:
            cid = str(case_item.case_id).strip()
            entry: Dict[str, Any] = {
                "case_id": cid,
                "display_name": case_item.display_name,
                "priority": str(getattr(case_item.priority, "value", case_item.priority)),
                "create_time": case_item.create_time.isoformat() if case_item.create_time else None,
                "summary_state": "UNKNOWN",
                "alert_recommendations_triggered": 0,
                "error": None,
            }
            try:
                summary_res = self.case_summary_workflow.execute(case_id=cid)
                entry["summary_state"] = summary_res.state
                if summary_res.summary:
                    entry["summary_preview"] = str(summary_res.summary)[:160]
            except Exception as exc:
                entry["summary_state"] = "ERROR"
                entry["error"] = str(exc)

            if include_alert_recommendations and entry["summary_state"] != "ERROR":
                try:
                    alerts = self.adapter.list_case_alerts(cid)
                    triggered_for_case = 0
                    for a in alerts[:10]:
                        aid = str(a.get("identifier") or a.get("name", "").split("/")[-1]).strip()
                        if not aid:
                            continue
                        try:
                            self.alert_recommendation_workflow.execute(case_id=cid, alert_id=aid)
                            triggered_for_case += 1
                        except Exception as alert_exc:
                            self.logger.debug(
                                f"Alert recommendation trigger skipped/failed for case {cid} alert {aid}: {alert_exc}"
                            )
                    entry["alert_recommendations_triggered"] = triggered_for_case
                except Exception as list_exc:
                    self.logger.debug(f"Could not list alerts for case {cid}: {list_exc}")

            return entry

        if candidate_cases:
            workers = min(8, len(candidate_cases))
            with ThreadPoolExecutor(max_workers=workers) as executor:
                future_map = {
                    executor.submit(_trigger_for_case, c): c
                    for c in candidate_cases
                }
                for fut in as_completed(future_map):
                    res_entry = fut.result()
                    case_details.append(res_entry)
                    st = res_entry.get("summary_state", "")
                    alert_recs_triggered += int(res_entry.get("alert_recommendations_triggered", 0) or 0)
                    if st == "SUCCESSFUL":
                        already_cached_count += 1
                        newly_processed_ids.append(res_entry["case_id"])
                    elif st in ("IN_PROGRESS", "PENDING", "SUMMARY_STATE_UNSPECIFIED", "RUNNING"):
                        initiated_in_progress_count += 1
                        newly_processed_ids.append(res_entry["case_id"])
                    else:
                        error_count += 1

        case_details.sort(key=lambda d: int(d["case_id"]) if str(d["case_id"]).isdigit() else str(d["case_id"]), reverse=True)

        return {
            "cases_fetched": len(batch.cases),
            "candidates_evaluated": len(candidate_cases),
            "skipped_already_processed": skipped_already_processed,
            "skipped_outside_window": skipped_outside_window,
            "initiated_in_progress_count": initiated_in_progress_count,
            "already_cached_count": already_cached_count,
            "error_count": error_count,
            "alert_recommendations_triggered": alert_recs_triggered,
            "newly_processed_case_ids": newly_processed_ids,
            "cases": case_details,
        }

    def sync_secops_homepage_dashboard(
        self,
        dashboard_title: str = "Google SecOps Homepage",
        dashboard_id: Optional[str] = None,
        community_categories: Optional[List[str]] = None,
        status_lookback_days: int = 30,
        max_release_notes: int = 4,
        max_community_posts: int = 6,
        include_tenant_health: bool = True,
        ai_executive_summary: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Synchronizes the Google SecOps Homepage Native Dashboard."""
        return self.homepage_dashboard_workflow.execute(
            dashboard_title=dashboard_title,
            dashboard_id=dashboard_id,
            community_categories=community_categories,
            status_lookback_days=status_lookback_days,
            max_release_notes=max_release_notes,
            max_community_posts=max_community_posts,
            include_tenant_health=include_tenant_health,
            ai_executive_summary=ai_executive_summary,
        )

    def group_cases_by_entity(
        self,
        environments: Optional[List[str]] = None,
        lookback_hours: int = 24,
        grouping_window_hours: int = 24,
        min_shared_entities: int = 1,
        max_cases: int = 100,
        max_distinct_hosts_per_case: int = 2,
        include_enriched_entities: bool = False,
        require_shared_host_when_both_have_hosts: bool = True,
        dry_run: bool = True,
        post_wall_comment: bool = True,
        trigger_correlation_tag: bool = True,
        target_case_ids: Optional[List[Union[str, int]]] = None,
    ) -> Any:
        """Executes GroupCasesByEntityWorkflow to discover and merge open cases sharing high-signal entities."""
        return self.case_grouping_workflow.execute(
            environments=environments,
            lookback_hours=lookback_hours,
            grouping_window_hours=grouping_window_hours,
            min_shared_entities=min_shared_entities,
            max_cases=max_cases,
            max_distinct_hosts_per_case=max_distinct_hosts_per_case,
            include_enriched_entities=include_enriched_entities,
            require_shared_host_when_both_have_hosts=require_shared_host_when_both_have_hosts,
            dry_run=dry_run,
            post_wall_comment=post_wall_comment,
            trigger_correlation_tag=trigger_correlation_tag,
            target_case_ids=target_case_ids,
        )

    def tune_case_detections(
        self,
        case_id: Optional[Union[str, int]] = None,
        rule_id: Optional[str] = None,
        lookback_days: int = 14,
        dominance_threshold: float = 0.15,
        apply_tuning: bool = False,
        ttl_days: int = 30,
        record_to_data_table: bool = True,
        post_wall_comment: bool = True,
        actor: str = "chris.martin@1823127835827.altostrat.com",
    ) -> Dict[str, Any]:
        """Executes AutonomousCaseDetectionTuningWorkflow for a SOAR Case and/or SIEM Rule."""
        return self.detection_tuning_workflow.execute(
            case_id=str(case_id) if case_id is not None else None,
            rule_id=rule_id,
            lookback_days=lookback_days,
            dominance_threshold=dominance_threshold,
            apply_tuning=apply_tuning,
            ttl_days=ttl_days,
            record_to_data_table=record_to_data_table,
            post_wall_comment=post_wall_comment,
            actor=actor,
        )

    def sync_detection_tuning_dashboard(
        self,
        dashboard_title: str = "Detection Tuning & FP Reduction Command Center",
        dashboard_id: Optional[str] = None,
        lookback_days: int = 7,
        top_rules_limit: int = 5,
    ) -> Dict[str, Any]:
        """Synchronizes the Detection Tuning & FP Reduction Command Center Native Dashboard."""
        return self.tuning_dashboard_workflow.execute(
            dashboard_title=dashboard_title,
            dashboard_id=dashboard_id,
            lookback_days=lookback_days,
            top_rules_limit=top_rules_limit,
        )

    def sync_tina_closure_dashboard(
        self,
        dashboard_title: str = "TINA Coverage & Case Closure Accuracy",
        dashboard_id: Optional[str] = None,
        lookback_hours: float = 72.0,
        environments: str = "*",
        max_cases: int = 100,
        emit_udm_events: bool = True,
        udm_namespace: str = "cymbal-ops",
        min_closed_ms: float = 0.0,
        sync_dashboard: bool = True,
        workers: int = 3,
    ) -> Dict[str, Any]:
        """Audits TINA coverage & closed-case verdict agreement, emits UDM events, and syncs Native Dashboard."""
        return self.tina_closure_dashboard_workflow.execute(
            dashboard_title=dashboard_title,
            dashboard_id=dashboard_id,
            lookback_hours=lookback_hours,
            environments=environments,
            max_cases=max_cases,
            emit_udm_events=emit_udm_events,
            udm_namespace=udm_namespace,
            min_closed_ms=min_closed_ms,
            sync_dashboard=sync_dashboard,
            workers=workers,
        )

    def sync_context_agent_readiness(
        self,
        environments: str = "*",
        apply: bool = False,
        ai_only: bool = True,
        enable_remediation_for_healthy: bool = True,
        include_system_default: bool = True,
        workers: int = 4,
    ) -> Dict[str, Any]:
        """Tests all configured SOAR integration instances via :executeTest and optionally gates ContextAgent."""
        return self.context_agent_readiness_workflow.execute(
            environments=environments,
            apply=apply,
            ai_only=ai_only,
            enable_remediation_for_healthy=enable_remediation_for_healthy,
            include_system_default=include_system_default,
            workers=workers,
        )

    def map_entity_blast_radius(
        self,
        case_id: Union[str, int],
        lookback_hours: int = 48,
        include_udm_precursors: bool = True,
        include_related_cases: bool = True,
        max_nodes: int = 28,
        entity_filter: Optional[List[str]] = None,
        entity_filter_mode: str = "AUTO",
        adk_result: Optional[Union[str, Dict[str, Any]]] = None,
        cached_correlation: Optional[Dict[str, Any]] = None,
        cached_related_cases: Optional[Dict[str, Any]] = None,
        post_wall_comment: bool = False,
        secops_ui_base_url: str = "",
    ) -> Any:
        """Executes MapEntityBlastRadiusWorkflow to construct an interactive Case Entity & Detection Topology."""
        return self.blast_radius_workflow.execute(
            case_id=case_id,
            lookback_hours=lookback_hours,
            include_udm_precursors=include_udm_precursors,
            include_related_cases=include_related_cases,
            max_nodes=max_nodes,
            entity_filter=entity_filter,
            entity_filter_mode=entity_filter_mode,
            adk_result=adk_result,
            cached_correlation=cached_correlation,
            cached_related_cases=cached_related_cases,
            post_wall_comment=post_wall_comment,
            secops_ui_base_url=secops_ui_base_url,
        )

    def build_kill_chain_timeline(
        self,
        case_id: Union[str, int],
        lookback_hours: int = 48,
        include_udm_precursors: bool = True,
        max_timeline_events: int = 50,
        entity_filter: Optional[List[str]] = None,
        entity_filter_mode: str = "AUTO",
        adk_result: Optional[Union[str, Dict[str, Any]]] = None,
        cached_correlation: Optional[Dict[str, Any]] = None,
        post_wall_comment: bool = False,
        secops_ui_base_url: str = "",
    ) -> Any:
        """Executes BuildKillChainTimelineWorkflow to construct a chronological multi-lane Kill-Chain Swimlane."""
        return self.kill_chain_workflow.execute(
            case_id=case_id,
            lookback_hours=lookback_hours,
            include_udm_precursors=include_udm_precursors,
            max_timeline_events=max_timeline_events,
            entity_filter=entity_filter,
            entity_filter_mode=entity_filter_mode,
            adk_result=adk_result,
            cached_correlation=cached_correlation,
            post_wall_comment=post_wall_comment,
            secops_ui_base_url=secops_ui_base_url,
        )

    def tag_tina_triaged_cases(
        self,
        tag: str = "Triage Agent",
        lookback_minutes: int = 60,
        max_investigations: int = 50,
        completed_only: bool = True,
        verdicts: Optional[List[str]] = None,
        tag_verdict_suffix: bool = False,
        post_wall_comment: bool = False,
        processed_keys: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Polls Chronicle TINA investigations, resolves the corresponding SOAR Case IDs, and tags them."""
        from datetime import datetime, timedelta, timezone
        from engine.parsing import parse_timestamp

        clean_tag = str(tag or "Triage Agent").strip() or "Triage Agent"
        verdict_set = (
            {v.strip().upper() for v in verdicts if v and v.strip()}
            if verdicts
            else set()
        )
        seen_keys = {str(k).strip() for k in (processed_keys or []) if str(k).strip()}

        now_utc = datetime.now(timezone.utc)
        cutoff_dt = (
            now_utc - timedelta(minutes=max(1, int(lookback_minutes)))
            if lookback_minutes and int(lookback_minutes) > 0
            else None
        )

        # Fetch up to max_investigations from Chronicle TINA Investigations endpoint
        raw_investigations: List[Dict[str, Any]] = []
        page_token: Optional[str] = None
        target_limit = max(1, min(500, int(max_investigations or 50)))

        while len(raw_investigations) < target_limit:
            batch_size = min(100, target_limit - len(raw_investigations))
            res = self.adapter.list_investigations(
                page_size=batch_size,
                page_token=page_token,
                order_by="start_time desc",
            )
            batch = res.get("investigations", []) if isinstance(res, dict) else []
            if not batch:
                break
            raw_investigations.extend([item for item in batch if isinstance(item, dict)])
            page_token = res.get("nextPageToken") if isinstance(res, dict) else None
            if not page_token:
                break

        investigations_evaluated = 0
        detections_processed = 0
        cases_tagged_count = 0
        skipped_already_processed = 0
        skipped_outside_window = 0
        skipped_incomplete = 0
        skipped_verdict_mismatch = 0
        error_count = 0

        newly_processed_keys: List[str] = []
        tagged_case_ids: List[str] = []
        case_records: List[Dict[str, Any]] = []
        tagged_in_this_run: set = set()

        for inv in raw_investigations[:target_limit]:
            investigations_evaluated += 1
            inv_name = str(inv.get("name", "")).strip()
            inv_id = inv_name.split("/")[-1] if inv_name else str(inv.get("id", "")).strip()
            status = str(inv.get("status", "")).strip().upper()
            verdict = str(inv.get("verdict", "")).strip().upper()
            confidence = str(inv.get("confidence", "")).strip().upper()
            summary_text = str(inv.get("summary", "")).strip()

            # 1. Check lookback time window (publishTime / updateTime / timeRange.startTime)
            inv_ts = (
                parse_timestamp(inv.get("publishTime"))
                or parse_timestamp(inv.get("updateTime"))
                or parse_timestamp((inv.get("timeRange") or {}).get("startTime"))
            )
            if cutoff_dt and inv_ts and inv_ts < cutoff_dt:
                skipped_outside_window += 1
                continue

            # 2. Check completion status
            if completed_only and status and "COMPLETED" not in status:
                skipped_incomplete += 1
                continue

            # 3. Check verdict filter
            if verdict_set and verdict not in verdict_set:
                skipped_verdict_mismatch += 1
                continue

            # 4. Check if investigation was already processed
            if inv_id and inv_id in seen_keys:
                skipped_already_processed += 1
                continue

            alert_ids = (inv.get("alerts") or {}).get("ids") or []
            if not isinstance(alert_ids, list) or not alert_ids:
                continue

            inv_succeeded = False
            for det_id in alert_ids:
                det_id_str = str(det_id).strip()
                if not det_id_str:
                    continue
                detections_processed += 1

                try:
                    alert_data = self.adapter.legacy_get_alert(det_id_str, include_detections=False)
                    alert_obj = alert_data.get("alert") if isinstance(alert_data, dict) else None
                    if not isinstance(alert_obj, dict) or not alert_obj.get("caseName"):
                        self._log_info(
                            f"Alert '{det_id_str}' (investigation '{inv_id}') has no SOAR caseName; skipping."
                        )
                        continue

                    case_name = str(alert_obj["caseName"]).strip()
                    rule_name = "N/A"
                    alert_state = "N/A"
                    detections_list = alert_obj.get("detection")
                    if isinstance(detections_list, list) and detections_list:
                        first_det = detections_list[0] if isinstance(detections_list[0], dict) else {}
                        rule_name = str(first_det.get("ruleName", "N/A"))
                        alert_state = str(first_det.get("alertState", "N/A"))

                    case_details_resp = self.adapter.legacy_batch_get_cases(case_name)
                    cases_list = (
                        case_details_resp.get("cases")
                        if isinstance(case_details_resp, dict)
                        else None
                    )
                    if not isinstance(cases_list, list) or not cases_list:
                        self._log_info(
                            f"Could not resolve SOAR Case for caseName='{case_name}' (detection '{det_id_str}')."
                        )
                        continue

                    soar_info = (
                        cases_list[0].get("soarPlatformInfo")
                        if isinstance(cases_list[0], dict)
                        else {}
                    ) or {}
                    soar_case_id = str(soar_info.get("caseId", "")).strip()
                    if not soar_case_id:
                        self._log_info(
                            f"Missing soarPlatformInfo.caseId for caseName='{case_name}' (detection '{det_id_str}')."
                        )
                        continue

                    tags_applied: List[str] = []
                    self.adapter.add_case_tag(soar_case_id, clean_tag)
                    tags_applied.append(clean_tag)

                    if tag_verdict_suffix and verdict and verdict not in ("N/A", "NONE", "VERDICT_UNSPECIFIED"):
                        verdict_tag = f"{clean_tag}:{verdict}"
                        self.adapter.add_case_tag(soar_case_id, verdict_tag)
                        tags_applied.append(verdict_tag)

                    if post_wall_comment and soar_case_id not in tagged_in_this_run:
                        comment_body = (
                            f"[SecOps TINA Agent Tagged Case]\n"
                            f"- Investigation ID: {inv_id}\n"
                            f"- Detection ID: {det_id_str}\n"
                            f"- Rule Name: {rule_name}\n"
                            f"- TINA Verdict: {verdict or 'N/A'} (Confidence: {confidence or 'N/A'})\n"
                            f"- Tags Applied: {', '.join(tags_applied)}"
                        )
                        if summary_text:
                            comment_body += f"\n- TINA Summary: {summary_text[:1000]}"
                        try:
                            self.adapter.create_case_comment(soar_case_id, comment_body)
                        except Exception as c_exc:
                            self._log_info(
                                f"Tagged Case #{soar_case_id}, but Case Wall comment failed: {c_exc}"
                            )

                    if soar_case_id not in tagged_in_this_run:
                        tagged_in_this_run.add(soar_case_id)
                        tagged_case_ids.append(soar_case_id)
                        cases_tagged_count += 1

                    inv_succeeded = True
                    case_records.append(
                        {
                            "case_id": soar_case_id,
                            "case_name": case_name,
                            "investigation_id": inv_id,
                            "detection_id": det_id_str,
                            "rule_name": rule_name,
                            "alert_state": alert_state,
                            "verdict": verdict or "N/A",
                            "confidence": confidence or "N/A",
                            "status": status or "N/A",
                            "tags_applied": tags_applied,
                        }
                    )
                except Exception as exc:
                    error_count += 1
                    self._log_error(
                        f"Error processing detection '{det_id_str}' in investigation '{inv_id}': {exc}"
                    )

            if inv_succeeded and inv_id:
                newly_processed_keys.append(inv_id)
                seen_keys.add(inv_id)

        return {
            "tag": clean_tag,
            "lookback_minutes": lookback_minutes,
            "investigations_evaluated": investigations_evaluated,
            "detections_processed": detections_processed,
            "cases_tagged_count": cases_tagged_count,
            "tagged_case_ids": tagged_case_ids,
            "newly_processed_keys": newly_processed_keys,
            "skipped_already_processed": skipped_already_processed,
            "skipped_outside_window": skipped_outside_window,
            "skipped_incomplete": skipped_incomplete,
            "skipped_verdict_mismatch": skipped_verdict_mismatch,
            "error_count": error_count,
            "cases": case_records,
        }

    def tag_rema_remediation_cases(
        self,
        tag: str = "Remediation Agent",
        lookback_minutes: int = 60,
        max_plans: int = 50,
        outcomes: Optional[List[str]] = None,
        tag_outcome_suffix: bool = False,
        include_remediation_actions: bool = True,
        post_wall_comment: bool = False,
        processed_keys: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Polls Chronicle Remediation Agent (REMA) plans, resolves their SOAR Case IDs, and tags them."""
        from datetime import datetime, timedelta, timezone
        from engine.parsing import parse_timestamp

        clean_tag = str(tag or "Remediation Agent").strip() or "Remediation Agent"
        if outcomes is None:
            outcome_set = {"ACTIONS"}
        else:
            cleaned_outcomes = {o.strip().upper() for o in outcomes if o and o.strip()}
            outcome_set = (
                set()
                if any(o in ("ALL", "*") for o in cleaned_outcomes)
                else cleaned_outcomes
            )

        seen_keys = {str(k).strip() for k in (processed_keys or []) if str(k).strip()}

        now_utc = datetime.now(timezone.utc)
        cutoff_dt = (
            now_utc - timedelta(minutes=max(1, int(lookback_minutes)))
            if lookback_minutes and int(lookback_minutes) > 0
            else None
        )

        raw_plans: List[Dict[str, Any]] = []
        page_token: Optional[str] = None
        target_limit = max(1, min(500, int(max_plans or 50)))

        while len(raw_plans) < target_limit:
            batch_size = min(100, target_limit - len(raw_plans))
            res = self.adapter.list_remediation_plans(
                page_size=batch_size,
                page_token=page_token,
                order_by="id desc",
            )
            batch = res.get("remediationPlans", []) if isinstance(res, dict) else []
            if not batch:
                break
            raw_plans.extend([item for item in batch if isinstance(item, dict)])
            page_token = res.get("nextPageToken") if isinstance(res, dict) else None
            if not page_token:
                break

        plans_evaluated = 0
        cases_tagged_count = 0
        skipped_already_processed = 0
        skipped_outside_window = 0
        skipped_outcome_mismatch = 0
        error_count = 0

        newly_processed_keys: List[str] = []
        tagged_case_ids: List[str] = []
        plan_records: List[Dict[str, Any]] = []
        tagged_in_this_run: set = set()

        for plan in raw_plans[:target_limit]:
            plans_evaluated += 1
            plan_name = str(plan.get("name", "")).strip()
            plan_id = plan_name.split("/")[-1] if plan_name else str(plan.get("id", "")).strip()
            rema_key = f"rema:{plan_id}" if plan_id else ""

            case_id_raw = plan.get("caseId")
            soar_case_id = str(case_id_raw).strip() if case_id_raw is not None else ""
            if not soar_case_id or soar_case_id == "0":
                continue

            state = str(plan.get("state", "")).strip().upper()
            plan_meta = plan.get("planMetadata") if isinstance(plan.get("planMetadata"), dict) else {}
            outcome = str(plan_meta.get("outcome", "")).strip().upper()
            use_case = str(plan.get("agentClassifiedUseCase", "")).strip()
            alert_name = str(plan.get("alertName", "")).strip()
            siem_alert_id = str(plan.get("siemAlertId") or plan.get("alertId") or "").strip()
            planning_summary = str(
                plan.get("statusDetails")
                or ((plan.get("planData") or {}).get("planning_summary") if isinstance(plan.get("planData"), dict) else "")
                or ""
            ).strip()

            # 1. Check lookback time window (createTime / updateTime)
            plan_ts = (
                parse_timestamp(plan.get("createTime"))
                or parse_timestamp(plan.get("updateTime"))
            )
            if cutoff_dt and plan_ts and plan_ts < cutoff_dt:
                skipped_outside_window += 1
                continue

            # 2. Check outcome filter (default: only 'ACTIONS')
            if outcome_set and outcome not in outcome_set:
                skipped_outcome_mismatch += 1
                continue

            # 3. Check if already processed
            if rema_key and (rema_key in seen_keys or plan_id in seen_keys):
                skipped_already_processed += 1
                continue

            try:
                actions_summary: List[str] = []
                if include_remediation_actions and plan_id and outcome == "ACTIONS":
                    try:
                        acts_resp = self.adapter.list_remediation_actions(plan_id, page_size=100)
                        acts_list = (
                            acts_resp.get("remediationActions", [])
                            if isinstance(acts_resp, dict)
                            else []
                        )
                        for act in acts_list:
                            if isinstance(act, dict):
                                integ = str(act.get("integrationId", "")).strip()
                                disp = str(act.get("displayName", "")).strip()
                                if integ and disp:
                                    actions_summary.append(f"{integ}:{disp}")
                                elif disp:
                                    actions_summary.append(disp)
                    except Exception as act_exc:
                        self._log_info(
                            f"Could not fetch remediationActions for plan '{plan_id}': {act_exc}"
                        )

                tags_applied: List[str] = []
                self.adapter.add_case_tag(soar_case_id, clean_tag)
                tags_applied.append(clean_tag)

                if tag_outcome_suffix and outcome:
                    suffix_tag = f"{clean_tag}:{outcome}"
                    self.adapter.add_case_tag(soar_case_id, suffix_tag)
                    tags_applied.append(suffix_tag)

                if post_wall_comment and soar_case_id not in tagged_in_this_run:
                    comment_lines = [
                        "[SecOps Remediation Agent (REMA) Tagged Case]",
                        f"- Remediation Plan ID: {plan_id}",
                        f"- Alert Name: {alert_name or 'N/A'} ({siem_alert_id or 'N/A'})",
                        f"- Classified Use Case: {use_case or 'N/A'}",
                        f"- Plan Outcome: {outcome or 'N/A'} ({state or 'N/A'})",
                        f"- Tags Applied: {', '.join(tags_applied)}",
                    ]
                    if actions_summary:
                        comment_lines.append(f"- Proposed Actions ({len(actions_summary)}): {', '.join(actions_summary)}")
                    if planning_summary:
                        comment_lines.append(f"- Planning Summary: {planning_summary[:1000]}")
                    try:
                        self.adapter.create_case_comment(soar_case_id, "\n".join(comment_lines))
                    except Exception as c_exc:
                        self._log_info(
                            f"Tagged Case #{soar_case_id}, but REMA Case Wall comment failed: {c_exc}"
                        )

                if soar_case_id not in tagged_in_this_run:
                    tagged_in_this_run.add(soar_case_id)
                    tagged_case_ids.append(soar_case_id)
                    cases_tagged_count += 1

                if rema_key:
                    newly_processed_keys.append(rema_key)
                    seen_keys.add(rema_key)

                plan_records.append(
                    {
                        "case_id": soar_case_id,
                        "plan_id": plan_id,
                        "alert_name": alert_name,
                        "siem_alert_id": siem_alert_id,
                        "state": state,
                        "outcome": outcome,
                        "use_case": use_case,
                        "actions_count": len(actions_summary),
                        "actions": actions_summary,
                        "tags_applied": tags_applied,
                    }
                )
            except Exception as exc:
                error_count += 1
                self._log_error(
                    f"Error tagging Case #{soar_case_id} for REMA plan '{plan_id}': {exc}"
                )

        return {
            "tag": clean_tag,
            "lookback_minutes": lookback_minutes,
            "plans_evaluated": plans_evaluated,
            "cases_tagged_count": cases_tagged_count,
            "tagged_case_ids": tagged_case_ids,
            "newly_processed_keys": newly_processed_keys,
            "skipped_already_processed": skipped_already_processed,
            "skipped_outside_window": skipped_outside_window,
            "skipped_outcome_mismatch": skipped_outcome_mismatch,
            "error_count": error_count,
            "plans": plan_records,
        }
