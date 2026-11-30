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
SCRIPT_NAME = "Sync TINA Case Closure Dashboard Job"
WATERMARK_KEY = "tina_closure_last_closed_ms"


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


def _parse_float(val, default: float) -> float:
    try:
        return float(str(val).strip())
    except (ValueError, TypeError):
        return default


def _parse_int(val, default: int) -> int:
    try:
        return int(str(val).strip())
    except (ValueError, TypeError):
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

        dashboard_title = str(
            _get_param(siemplify, "Dashboard Title", "TINA Coverage & Case Closure Accuracy")
        ).strip()
        dashboard_id = str(_get_param(siemplify, "Dashboard ID", "")).strip() or None
        lookback_hours = _parse_float(_get_param(siemplify, "Lookback Hours", "72"), default=72.0)
        environments = str(_get_param(siemplify, "Environments", "*")).strip() or "*"
        max_cases = _parse_int(_get_param(siemplify, "Max Cases", "100"), default=100)
        emit_udm_events = _parse_bool(_get_param(siemplify, "Emit UDM Audit Events", "true"), default=True)
        udm_namespace = str(_get_param(siemplify, "UDM Namespace", "cymbal-ops")).strip() or "cymbal-ops"
        sync_dashboard = _parse_bool(_get_param(siemplify, "Sync Native Dashboard", "true"), default=True)

        # Read incremental watermark for UDM event deduplication
        min_closed_ms = 0.0
        try:
            raw_wm = siemplify.get_scoped_job_context_property(WATERMARK_KEY)
            if raw_wm:
                min_closed_ms = _parse_float(raw_wm, 0.0)
        except Exception as wm_err:
            logger.info(f"Watermark read skipped ({wm_err}); defaulting to 0.0")

        manager = SecOpsSDKEngineManager(
            customer_id=customer_id,
            project_id=project_id,
            region=region,
            service_account_json=sa_json,
            workload_identity_email=workload_identity_email,
            logger=logger,
        )

        res = manager.sync_tina_closure_dashboard(
            dashboard_title=dashboard_title,
            dashboard_id=dashboard_id,
            lookback_hours=lookback_hours,
            environments=environments,
            max_cases=max_cases,
            emit_udm_events=emit_udm_events,
            udm_namespace=udm_namespace,
            min_closed_ms=min_closed_ms,
            sync_dashboard=sync_dashboard,
            workers=3,
        )

        new_wm = float(res.get("max_closed_ms") or 0.0)
        if emit_udm_events and new_wm > min_closed_ms:
            try:
                siemplify.set_scoped_job_context_property(WATERMARK_KEY, str(int(new_wm)))
            except Exception as wm_save_err:
                logger.warning(f"Watermark save warning: {wm_save_err}")

        logger.info(
            f"Audited {res.get('total_cases', 0)} closed cases ({res.get('total_alerts', 0)} alerts): "
            f"alert_cov={res.get('alert_coverage_pct', 0)}%, case_cov={res.get('case_coverage_pct', 0)}%, "
            f"agreement={res.get('matches', 0)}/{res.get('evaluable_cases', 0)} ({res.get('agreement_pct', 0)}%), "
            f"udm_emitted={res.get('udm_events_emitted', 0)}, dashboard_id={res.get('dashboard_id', 'N/A')}."
        )

    except Exception as exc:
        logger.error(f"Error in {SCRIPT_NAME}: {_safe_ascii(exc)}")
        raise
    finally:
        logger.info(f"================= {SCRIPT_NAME} Completed =================")
        siemplify.end_script()


if __name__ == "__main__":
    main()
