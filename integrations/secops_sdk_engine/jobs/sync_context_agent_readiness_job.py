import os
import sys
import unicodedata

# Ensure core directory is on sys.path for SOAR runtime
_current_dir = os.path.dirname(os.path.abspath(__file__))
_core_dir = os.path.join(os.path.dirname(_current_dir), "core")
for _p in [_core_dir, _current_dir]:
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)

from SiemplifyJob import SiemplifyJob
from SiemplifyUtils import output_handler
from SecOpsSDKEngineManager import SafeLogger, SecOpsSDKEngineManager

INTEGRATION_NAME = "SecOpsSDKEngine"
SCRIPT_NAME = "Sync Context Agent Active Integrations Job"


def _get_param(siemplify: SiemplifyJob, name: str, default=None, is_mandatory: bool = False):
    try:
        val = siemplify.extract_job_param(param_name=name, default_value=default, is_mandatory=is_mandatory)
        if val is not None and str(val).strip() != "":
            return val
    except Exception:
        pass
    raw_params = getattr(siemplify, "parameters", {}) or {}
    val = raw_params.get(name, default)
    return val if (val is not None and str(val).strip() != "") else default


def _parse_bool(val, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() in ("true", "1", "yes")
    return default


def _safe_ascii(text: str) -> str:
    return unicodedata.normalize("NFKD", str(text)).encode("ascii", "ignore").decode("ascii")


@output_handler
def main():
    siemplify = SiemplifyJob()
    siemplify.script_name = SCRIPT_NAME
    logger = SafeLogger(siemplify.LOGGER)
    logger.info(f"================= {SCRIPT_NAME} Started =================")

    try:
        customer_id = (
            _get_param(siemplify, "Customer ID", "")
            or siemplify.extract_configuration_param(INTEGRATION_NAME, "SecOps Customer ID", default_value="")
            or siemplify.extract_configuration_param(INTEGRATION_NAME, "Customer ID", default_value="")
        )
        project_id = (
            _get_param(siemplify, "GCP Project ID", "")
            or siemplify.extract_configuration_param(INTEGRATION_NAME, "GCP Project ID", default_value="")
        )
        region = (
            _get_param(siemplify, "Region", "")
            or siemplify.extract_configuration_param(INTEGRATION_NAME, "SecOps Region", default_value="")
            or siemplify.extract_configuration_param(INTEGRATION_NAME, "Region", default_value="us")
            or "us"
        )
        sa_json = siemplify.extract_configuration_param(
            INTEGRATION_NAME, "Service Account JSON", default_value="", print_value=False
        )
        workload_identity_email = siemplify.extract_configuration_param(
            INTEGRATION_NAME, "Workload Identity Email", default_value="", print_value=True
        )

        environments = str(_get_param(siemplify, "Environments", "*")).strip() or "*"
        apply_changes = _parse_bool(_get_param(siemplify, "Apply Changes", "false"), default=False)
        ai_only = _parse_bool(_get_param(siemplify, "AI Integrations Only", "true"), default=True)
        enable_remediation = _parse_bool(_get_param(siemplify, "Enable Remediation For Healthy", "true"), default=True)

        manager = SecOpsSDKEngineManager(
            customer_id=customer_id,
            project_id=project_id,
            region=region,
            service_account_json=sa_json,
            workload_identity_email=workload_identity_email,
            logger=logger,
        )

        res = manager.sync_context_agent_readiness(
            environments=environments,
            apply=apply_changes,
            ai_only=ai_only,
            enable_remediation_for_healthy=enable_remediation,
            include_system_default=True,
            workers=2,
        )

        logger.info(
            f"Readiness check ({res.get('status')}): total_instances={res.get('total_instances', 0)}, "
            f"status_counts={res.get('status_counts')}, "
            f"enabled_integrations={len(res.get('enabled_integrations', []))}, "
            f"disabled_integrations={len(res.get('disabled_integrations', []))}, "
            f"changes={res.get('changes_count', 0)}."
        )

    except Exception as exc:
        logger.error(f"Error in {SCRIPT_NAME}: {_safe_ascii(exc)}")
        raise
    finally:
        logger.info(f"================= {SCRIPT_NAME} Completed =================")
        siemplify.end_script()


if __name__ == "__main__":
    main()
