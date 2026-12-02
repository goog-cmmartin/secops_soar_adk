"""
Tag TINA Triaged Cases Job (with integrated Remediation Agent / REMA support)
for SecOpsSDKEngine in Google SecOps SOAR.

Periodically polls:
1. Google SecOps Gemini Triage & Investigation Agent (TINA) investigations
   (/v1alpha/.../investigations -> legacy:legacyGetAlert -> legacy:legacyBatchGetCases)
2. Google SecOps Gemini Remediation Agent (REMA) remediation plans
   (/v1alpha/.../remediationPlans?orderBy=id desc & remediationActions)

Resolves the corresponding SOAR Case IDs and applies customizable tags (e.g.
"Triage Agent" and "Remediation Agent"), with optional verdict/outcome suffix tags
and Case Wall summary comments.
"""

import json
import os
import sys

# Ensure core directory is on sys.path for SOAR runtime
_current_dir = os.path.dirname(os.path.abspath(__file__))
_core_dir = os.path.join(os.path.dirname(_current_dir), "core")
for _p in [_core_dir, _current_dir]:
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)

from SiemplifyJob import SiemplifyJob
from SiemplifyUtils import output_handler

try:
    from SecOpsSDKEngineManager import SecOpsSDKEngineManager
except ImportError:
    from core.SecOpsSDKEngineManager import SecOpsSDKEngineManager

JOB_NAME = "Tag TINA Triaged Cases Job"
INTEGRATION_NAME = "SecOpsSDKEngine"
PROCESSED_TINA_INV_CONTEXT_KEY = "tagged_tina_investigation_ids_v1"
MAX_STORED_INV_IDS = 1500


def _parse_bool(val, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() in ("true", "1", "yes")
    return default


def _parse_int(val, default: int) -> int:
    try:
        return int(str(val).strip())
    except (ValueError, TypeError):
        return default


def _safe_extract_config(siemplify: SiemplifyJob, param_name: str, default_value: str = "") -> str:
    try:
        val = siemplify.extract_configuration_param(
            INTEGRATION_NAME, param_name, default_value=default_value
        )
        return str(val).strip() if val is not None else default_value
    except Exception:
        return default_value


def _load_processed_keys(siemplify: SiemplifyJob) -> list:
    try:
        raw = siemplify.get_scoped_job_context_property(PROCESSED_TINA_INV_CONTEXT_KEY)
        if not raw:
            return []
        parsed = json.loads(raw) if isinstance(raw, str) else raw
        if isinstance(parsed, list):
            return [str(x).strip() for x in parsed if str(x).strip()]
    except Exception as exc:
        siemplify.LOGGER.info(f"Job context property not yet initialized ({exc}); starting fresh.")
    return []


def _save_processed_keys(siemplify: SiemplifyJob, keys: list) -> None:
    try:
        deduped = []
        seen = set()
        for k in keys:
            s = str(k).strip()
            if s and s not in seen:
                seen.add(s)
                deduped.append(s)
        bounded = deduped[-MAX_STORED_INV_IDS:]
        siemplify.set_scoped_job_context_property(
            PROCESSED_TINA_INV_CONTEXT_KEY, json.dumps(bounded)
        )
    except Exception as exc:
        siemplify.LOGGER.info(f"Could not persist processed TINA/REMA IDs to job context: {exc}")


@output_handler
def main():
    siemplify = SiemplifyJob()
    siemplify.script_name = JOB_NAME
    siemplify.LOGGER.info("================= Tag TINA & REMA Agent Cases Job Started =================")

    try:
        # 1. Extract Job Parameters
        enable_tina_raw = siemplify.extract_job_param(
            param_name="Enable TINA Tagging",
            default_value="true",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        enable_tina = _parse_bool(enable_tina_raw, default=True)

        case_tag_raw = siemplify.extract_job_param(
            param_name="Case Tag",
            default_value="Triage Agent",
            input_type=str,
            is_mandatory=True,
            print_value=True,
        )
        case_tag = str(case_tag_raw or "Triage Agent").strip() or "Triage Agent"

        enable_rema_raw = siemplify.extract_job_param(
            param_name="Enable REMA Tagging",
            default_value="true",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        enable_rema = _parse_bool(enable_rema_raw, default=True)

        rema_tag_raw = siemplify.extract_job_param(
            param_name="REMA Case Tag",
            default_value="Remediation Agent",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        rema_tag = str(rema_tag_raw or "Remediation Agent").strip() or "Remediation Agent"

        rema_outcome_raw = siemplify.extract_job_param(
            param_name="REMA Outcome Filter",
            default_value="ACTIONS",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        rema_outcomes = (
            [o.strip().upper() for o in str(rema_outcome_raw).split(",") if o.strip()]
            if rema_outcome_raw and str(rema_outcome_raw).strip()
            else ["ACTIONS"]
        )

        tag_rema_suffix_raw = siemplify.extract_job_param(
            param_name="Tag REMA Outcome Suffix",
            default_value="false",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        tag_rema_suffix = _parse_bool(tag_rema_suffix_raw, default=False)

        lookback_raw = siemplify.extract_job_param(
            param_name="Lookback Minutes",
            default_value="60",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        lookback_minutes = max(0, _parse_int(lookback_raw, default=60))

        max_inv_raw = siemplify.extract_job_param(
            param_name="Max Investigations Per Run",
            default_value="50",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        max_investigations = max(1, min(500, _parse_int(max_inv_raw, default=50)))

        completed_only_raw = siemplify.extract_job_param(
            param_name="Completed Investigations Only",
            default_value="true",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        completed_only = _parse_bool(completed_only_raw, default=True)

        verdict_filter_raw = siemplify.extract_job_param(
            param_name="Verdict Filter",
            default_value="",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        verdicts = (
            [v.strip().upper() for v in str(verdict_filter_raw).split(",") if v.strip()]
            if verdict_filter_raw and str(verdict_filter_raw).strip()
            else None
        )

        tag_verdict_raw = siemplify.extract_job_param(
            param_name="Tag Verdict Suffix",
            default_value="false",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        tag_verdict_suffix = _parse_bool(tag_verdict_raw, default=False)

        post_comment_raw = siemplify.extract_job_param(
            param_name="Post Case Wall Comment",
            default_value="false",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        post_wall_comment = _parse_bool(post_comment_raw, default=False)

        force_retag_raw = siemplify.extract_job_param(
            param_name="Force Re-Tag Processed Cases",
            default_value="false",
            input_type=str,
            is_mandatory=False,
            print_value=True,
        )
        force_retag = _parse_bool(force_retag_raw, default=False)

        # 2. Extract Integration Configuration Parameters
        customer_id = (
            _safe_extract_config(siemplify, "SecOps Customer ID")
            or os.environ.get("SECOPS_CUSTOMER_ID")
        )
        project_id = (
            _safe_extract_config(siemplify, "GCP Project ID")
            or os.environ.get("GCP_PROJECT_ID")
        )
        region = _safe_extract_config(siemplify, "SecOps Region", default_value="us") or "us"
        sa_json = _safe_extract_config(siemplify, "Service Account JSON")
        workload_identity_email = _safe_extract_config(siemplify, "Workload Identity Email")
        verify_ssl = _parse_bool(
            _safe_extract_config(siemplify, "Verify SSL", default_value="true"),
            default=True,
        )

        # 3. Load Processed Investigation & Plan IDs from Job Context
        processed_keys = [] if force_retag else _load_processed_keys(siemplify)
        newly_processed_all = []

        # 4. Initialize Manager
        manager = SecOpsSDKEngineManager(
            customer_id=customer_id,
            project_id=project_id,
            region=region,
            service_account_json=sa_json,
            workload_identity_email=workload_identity_email,
            verify_ssl=verify_ssl,
            logger=siemplify.LOGGER,
        )

        # 5. Run TINA Case Tagging (if enabled)
        if enable_tina:
            summary = manager.tag_tina_triaged_cases(
                tag=case_tag,
                lookback_minutes=lookback_minutes,
                max_investigations=max_investigations,
                completed_only=completed_only,
                verdicts=verdicts,
                tag_verdict_suffix=tag_verdict_suffix,
                post_wall_comment=post_wall_comment,
                processed_keys=processed_keys,
            )
            newly_processed_all.extend(summary.get("newly_processed_keys", []))

            siemplify.LOGGER.info(
                f"TINA Tagging Complete: investigations_evaluated={summary.get('investigations_evaluated', 0)}, "
                f"detections_processed={summary.get('detections_processed', 0)}, "
                f"cases_tagged={summary.get('cases_tagged_count', 0)}, "
                f"skipped_already_processed={summary.get('skipped_already_processed', 0)}, "
                f"skipped_outside_window={summary.get('skipped_outside_window', 0)}, "
                f"skipped_incomplete={summary.get('skipped_incomplete', 0)}, "
                f"errors={summary.get('error_count', 0)}."
            )
            for c in summary.get("cases", []):
                siemplify.LOGGER.info(
                    f"  - [TINA] Case #{c.get('case_id')} | Rule='{c.get('rule_name')}' | "
                    f"Detection={c.get('detection_id')} | Verdict={c.get('verdict')} | "
                    f"Tags={c.get('tags_applied')}"
                )
        else:
            siemplify.LOGGER.info("TINA Tagging is disabled via job parameters; skipping.")

        # 6. Run REMA Remediation Plan Case Tagging (if enabled)
        if enable_rema:
            rema_summary = manager.tag_rema_remediation_cases(
                tag=rema_tag,
                lookback_minutes=lookback_minutes,
                max_plans=max_investigations,
                outcomes=rema_outcomes,
                tag_outcome_suffix=tag_rema_suffix,
                include_remediation_actions=True,
                post_wall_comment=post_wall_comment,
                processed_keys=processed_keys,
            )
            newly_processed_all.extend(rema_summary.get("newly_processed_keys", []))

            siemplify.LOGGER.info(
                f"REMA Tagging Complete: plans_evaluated={rema_summary.get('plans_evaluated', 0)}, "
                f"cases_tagged={rema_summary.get('cases_tagged_count', 0)}, "
                f"skipped_already_processed={rema_summary.get('skipped_already_processed', 0)}, "
                f"skipped_outside_window={rema_summary.get('skipped_outside_window', 0)}, "
                f"skipped_outcome_mismatch={rema_summary.get('skipped_outcome_mismatch', 0)}, "
                f"errors={rema_summary.get('error_count', 0)}."
            )
            for p in rema_summary.get("plans", []):
                siemplify.LOGGER.info(
                    f"  - [REMA] Case #{p.get('case_id')} | Plan={p.get('plan_id')} | "
                    f"UseCase='{p.get('use_case')}' | Outcome={p.get('outcome')} | "
                    f"Actions={p.get('actions')} | Tags={p.get('tags_applied')}"
                )
        else:
            siemplify.LOGGER.info("REMA Tagging is disabled via job parameters; skipping.")

        # 7. Persist updated processed IDs
        if newly_processed_all:
            _save_processed_keys(siemplify, processed_keys + newly_processed_all)

    except Exception as e:
        siemplify.LOGGER.error(f"Error during Tag TINA & REMA Cases Job: {e}")
        raise

    siemplify.LOGGER.info("================= Tag TINA & REMA Agent Cases Job Ended =================")


if __name__ == "__main__":
    main()
