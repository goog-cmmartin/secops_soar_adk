"""TINA-to-SOAR Case Closure Coverage and Verdict Agreement Workflow.

Evaluates closed Google SecOps SOAR cases over a lookback window:
  1. Alert-level and Case-level Gemini TINA investigation coverage.
  2. Case-level TINA verdict vs. final CASE_CLOSED reason agreement
     (separating MAINTENANCE / UNKNOWN closures so they do not skew accuracy).
  3. Optional direct UDM event emission (POST .../events:import, product_event_type
     TINA_CASE_CLOSURE_AUDIT) with incremental watermark deduplication.
  4. Native Google SecOps Dashboard sync ('TINA Coverage & Case Closure Accuracy').
"""
from __future__ import annotations

from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
import json
import logging
import re
import time
from typing import Any, Dict, List, Optional, Set

from adapters.google_secops import GoogleSecOpsAdapter

logger = logging.getLogger(__name__)

ROOT_CAUSE_RE = re.compile(r"Case closed root cause:\s*(.+)", re.I)
REASON_RE = re.compile(r"Reason:\s*(.+)", re.I)
AUDIT_EVENT_TYPE = "TINA_CASE_CLOSURE_AUDIT"


def _parse_ms(raw: Any) -> Optional[float]:
    if raw is None:
        return None
    s = str(raw).strip()
    if s.isdigit():
        val = float(s)
        return val * 1000.0 if val < 1e11 else val
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt.timestamp() * 1000.0
    except Exception:
        return None


def _normalize_close_reason(raw_reason: str) -> str:
    r = (raw_reason or "").strip().lower()
    if not r:
        return "UNKNOWN"
    if "not malicious" in r or "not_malicious" in r or "false positive" in r or "benign" in r:
        return "NOT_MALICIOUS"
    if "malicious" in r:
        return "MALICIOUS"
    if "maintenance" in r:
        return "MAINTENANCE"
    return raw_reason.strip().upper()


def _normalize_tina_verdict(raw_verdict: str) -> str:
    v = (raw_verdict or "").strip().upper()
    if not v:
        return "NONE"
    if "TRUE_POSITIVE" in v or "MALICIOUS" in v:
        return "MALICIOUS"
    if "FALSE_POSITIVE" in v or "BENIGN" in v or "NOT_MALICIOUS" in v:
        return "NOT_MALICIOUS"
    return "INCONCLUSIVE"


def _classify_closer(comment: str, creator: str) -> str:
    c_low = (comment or "").lower()
    if "cymbal ai case closure" in c_low or "gemini decision" in c_low:
        return "AI Case Closure"
    if "cymbal case lifecycle manager" in c_low:
        return "Case Lifecycle Script"
    if (creator or "").lower() in ("siemplify automation", "system"):
        return "SOAR Automation"
    return f"Analyst ({creator or 'unknown'})"


class SyncTinaClosureDashboardWorkflow:
    """Audits TINA coverage & verdict agreement on closed SOAR cases and syncs a Native Dashboard."""

    def __init__(self, adapter: GoogleSecOpsAdapter):
        self.adapter = adapter

    def _request_with_retry(self, fn, *args, **kwargs):
        for attempt in range(5):
            try:
                return fn(*args, **kwargs)
            except Exception as exc:
                msg = str(exc)
                if ("429" in msg or "RESOURCE_EXHAUSTED" in msg) and attempt < 4:
                    time.sleep(4.0 * (2 ** attempt))
                    continue
                if any(c in msg for c in ("500", "502", "503")) and attempt < 4:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise

    def _fetch_closed_cases(
        self,
        cutoff_ms: float,
        envs: Set[str],
        max_cases: int,
    ) -> List[Dict[str, Any]]:
        cases: List[Dict[str, Any]] = []
        token: Optional[str] = None
        while len(cases) < max_cases:
            resp = self._request_with_retry(
                self.adapter.list_cases,
                filter='status="CLOSED"',
                page_size=200,
                page_token=token,
            )
            batch = resp.get("cases", []) if isinstance(resp, dict) else []
            if not batch:
                break
            all_older = True
            for c in batch:
                upd_ms = _parse_ms(c.get("updateTime")) or _parse_ms(c.get("createTime")) or 0.0
                if upd_ms >= cutoff_ms:
                    all_older = False
                else:
                    continue
                if (c.get("displayName") or "").strip().lower() == "moved alert":
                    continue
                env = c.get("environment") or ""
                if "*" not in envs and env not in envs:
                    continue
                cases.append(c)
                if len(cases) >= max_cases:
                    break
            token = resp.get("nextPageToken") if isinstance(resp, dict) else None
            if not token or all_older:
                break
        return cases

    def _build_investigation_index(
        self,
        cutoff_ms: float,
        max_pages: int = 15,
    ) -> Dict[str, Dict[str, Any]]:
        idx: Dict[str, Dict[str, Any]] = {}
        token: Optional[str] = None
        inv_cutoff_ms = cutoff_ms - (48.0 * 3_600_000.0)
        for _ in range(max_pages):
            resp = self._request_with_retry(
                self.adapter.list_investigations,
                page_size=200,
                page_token=token,
            )
            invs = resp.get("investigations", []) if isinstance(resp, dict) else []
            if not invs:
                break
            oldest_ms: Optional[float] = None
            for inv in invs:
                ts = _parse_ms(inv.get("updateTime")) or _parse_ms((inv.get("timeRange") or {}).get("startTime"))
                if ts is not None and (oldest_ms is None or ts < oldest_ms):
                    oldest_ms = ts
                for aid in (inv.get("alerts") or {}).get("ids") or []:
                    if aid not in idx:
                        idx[aid] = inv
            token = resp.get("nextPageToken") if isinstance(resp, dict) else None
            if not token or (oldest_ms is not None and oldest_ms < inv_cutoff_ms):
                break
        return idx

    def _inspect_case(
        self,
        case: Dict[str, Any],
        inv_index: Dict[str, Dict[str, Any]],
    ) -> Dict[str, Any]:
        cid = str(case.get("name", "").split("/")[-1])

        close_reason_raw = ""
        root_cause = ""
        close_comment = ""
        closed_by = ""
        closed_time_ms: Optional[float] = None

        wall = self._request_with_retry(self.adapter.list_case_wall_records, cid)
        recs = wall.get("caseWallRecords", []) if isinstance(wall, dict) else (wall or [])
        for rec in recs:
            if rec.get("activityKind") == "CASE_CLOSED":
                closed_by = rec.get("creatorUserId") or ""
                closed_time_ms = _parse_ms(rec.get("createTime"))
                try:
                    data = json.loads(rec.get("activityDataJson") or "{}")
                except Exception:
                    data = {}
                close_comment = data.get("comment") or ""
                desc = data.get("activityDescription") or ""
                m_rc = ROOT_CAUSE_RE.search(desc)
                m_rs = REASON_RE.search(desc)
                if m_rc:
                    root_cause = m_rc.group(1).strip()
                if m_rs:
                    close_reason_raw = m_rs.group(1).strip()
                break

        close_reason = _normalize_close_reason(close_reason_raw)
        closer_type = _classify_closer(close_comment, closed_by)

        raw_alerts = self._request_with_retry(self.adapter.list_case_alerts, cid)
        if isinstance(raw_alerts, dict):
            raw_alerts = raw_alerts.get("caseAlerts", [])

        alert_rows: List[Dict[str, Any]] = []
        tina_verdicts_completed: List[str] = []
        tina_confidences: List[str] = []
        completed_count = 0

        for al in raw_alerts or []:
            ticket_id = al.get("ticketId") or ""
            inv = inv_index.get(ticket_id)
            status = inv.get("status", "NO_INVESTIGATION") if inv else "NO_INVESTIGATION"
            raw_verdict = (inv.get("verdict") or "") if inv else ""
            norm_verdict = _normalize_tina_verdict(raw_verdict)
            conf = (inv.get("confidence") or "") if inv else ""
            if status == "STATUS_COMPLETED_SUCCESS":
                completed_count += 1
                if norm_verdict != "NONE":
                    tina_verdicts_completed.append(norm_verdict)
                if conf:
                    tina_confidences.append(conf)
            alert_rows.append(
                {
                    "alert_id": str(al.get("name", "").split("/")[-1]),
                    "ticket_id": ticket_id,
                    "rule": al.get("ruleGenerator") or al.get("displayName") or "",
                    "tina_status": status,
                    "tina_verdict": norm_verdict,
                    "tina_confidence": conf,
                }
            )

        n_alerts = len(alert_rows)
        if n_alerts == 0 or completed_count == 0:
            coverage_bucket = "NONE"
        elif completed_count == n_alerts:
            coverage_bucket = "FULL"
        else:
            coverage_bucket = "PARTIAL"

        if "MALICIOUS" in tina_verdicts_completed:
            case_tina_verdict = "MALICIOUS"
        elif tina_verdicts_completed and all(v == "NOT_MALICIOUS" for v in tina_verdicts_completed):
            case_tina_verdict = "NOT_MALICIOUS"
        elif tina_verdicts_completed:
            case_tina_verdict = "INCONCLUSIVE"
        else:
            case_tina_verdict = "NONE"

        if close_reason in ("MAINTENANCE", "UNKNOWN"):
            agreement = f"EXCLUDED_{close_reason}"
        elif case_tina_verdict in ("NONE", "INCONCLUSIVE"):
            agreement = f"NO_TINA_VERDICT ({case_tina_verdict})"
        elif case_tina_verdict == close_reason:
            agreement = f"MATCH_{close_reason}"
        else:
            agreement = f"MISMATCH_TINA_{case_tina_verdict}_VS_CLOSED_{close_reason}"

        return {
            "case_id": cid,
            "display_name": case.get("displayName") or "",
            "environment": case.get("environment") or "",
            "stage": case.get("stage") or "",
            "alert_count": n_alerts,
            "tina_completed_alerts": completed_count,
            "tina_coverage": coverage_bucket,
            "case_tina_verdict": case_tina_verdict,
            "tina_confidences": sorted(set(tina_confidences)),
            "close_reason": close_reason,
            "root_cause": root_cause,
            "closer_type": closer_type,
            "agreement": agreement,
            "closed_time_ms": closed_time_ms or 0.0,
            "closed_time_utc": (
                datetime.fromtimestamp(closed_time_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                if closed_time_ms
                else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            ),
            "alerts": alert_rows,
        }

    def _emit_udm_events(
        self,
        rows: List[Dict[str, Any]],
        namespace: str = "cymbal-ops",
        min_closed_ms: float = 0.0,
    ) -> int:
        """Emits 1 structured UDM GENERIC_EVENT per newly closed case via events:import."""
        to_emit = [r for r in rows if (r.get("closed_time_ms") or 0.0) > min_closed_ms]
        if not to_emit:
            return 0
        path = (
            f"/v1alpha/projects/{self.adapter.project_id}"
            f"/locations/{self.adapter.location}"
            f"/instances/{self.adapter.customer_id}/events:import"
        )
        emitted = 0
        chunk_size = 50
        for i in range(0, len(to_emit), chunk_size):
            chunk = to_emit[i : i + chunk_size]
            events_payload = []
            for r in chunk:
                udm_ev = {
                    "metadata": {
                        "event_timestamp": r["closed_time_utc"],
                        "event_type": "GENERIC_EVENT",
                        "vendor_name": "Google SecOps SDK Engine",
                        "product_name": "TINA Case Closure Audit",
                        "product_event_type": AUDIT_EVENT_TYPE,
                        "description": (
                            f"TINA closure audit for Case #{r['case_id']} "
                            f"({r['environment']}): {r['agreement']}"
                        ),
                        "base_labels": {"namespaces": [namespace]},
                    },
                    "security_result": [
                        {
                            "summary": r["agreement"],
                            "rule_name": r["display_name"][:180],
                            "detection_fields": [
                                {"key": "case_id", "value": str(r["case_id"])},
                                {"key": "soar_environment", "value": str(r["environment"])},
                                {"key": "tina_coverage", "value": str(r["tina_coverage"])},
                                {"key": "case_tina_verdict", "value": str(r["case_tina_verdict"])},
                                {"key": "tina_confidence", "value": ",".join(r["tina_confidences"]) or "NONE"},
                                {"key": "close_reason", "value": str(r["close_reason"])},
                                {"key": "root_cause", "value": str(r["root_cause"] or "None")},
                                {"key": "closer_type", "value": str(r["closer_type"])},
                                {"key": "agreement", "value": str(r["agreement"])},
                            ],
                        }
                    ],
                    "additional": {
                        "fields": {
                            "case_id": {"string_value": str(r["case_id"])},
                            "soar_environment": {"string_value": str(r["environment"])},
                            "alert_count": {"number_value": int(r["alert_count"])},
                            "tina_completed_alerts": {"number_value": int(r["tina_completed_alerts"])},
                            "tina_coverage": {"string_value": str(r["tina_coverage"])},
                            "case_tina_verdict": {"string_value": str(r["case_tina_verdict"])},
                            "close_reason": {"string_value": str(r["close_reason"])},
                            "closer_type": {"string_value": str(r["closer_type"])},
                            "agreement": {"string_value": str(r["agreement"])},
                        }
                    },
                }
                events_payload.append({"udm": udm_ev})
            self._request_with_retry(
                self.adapter._request,
                "POST",
                path,
                body={"inline_source": {"events": events_payload}},
            )
            emitted += len(chunk)
        return emitted

    def execute(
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
        from engine.domain import DashboardSearchQuery
        from engine.workflows.dashboards import (
            AddDashboardChartWorkflow,
            CreateDashboardWorkflow,
            GetDashboardDetailWorkflow,
            SearchDashboardsWorkflow,
            UpdateDashboardChartWorkflow,
            UpdateDashboardWorkflow,
        )

        now_utc = datetime.now(timezone.utc)
        refreshed_at_str = now_utc.strftime("%Y-%m-%d %H:%M UTC")
        cutoff_ms = (now_utc - timedelta(hours=lookback_hours)).timestamp() * 1000.0
        envs = {e.strip() for e in (environments or "*").split(",") if e.strip()} or {"*"}

        closed_cases = self._fetch_closed_cases(cutoff_ms, envs, max_cases)
        inv_index = self._build_investigation_index(cutoff_ms)

        rows: List[Dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futs = [pool.submit(self._inspect_case, c, inv_index) for c in closed_cases]
            for fut in as_completed(futs):
                rows.append(fut.result())
        rows.sort(key=lambda r: int(r["case_id"]) if r["case_id"].isdigit() else 0, reverse=True)

        total_cases = len(rows)
        all_alerts = [al for r in rows for al in r["alerts"]]
        total_alerts = len(all_alerts)
        alert_status_counts = Counter(al["tina_status"] for al in all_alerts)
        case_cov_counts = Counter(r["tina_coverage"] for r in rows)
        close_reason_counts = Counter(r["close_reason"] for r in rows)
        closer_counts = Counter(r["closer_type"] for r in rows)
        agreement_counts = Counter(r["agreement"] for r in rows)

        completed_alerts = alert_status_counts.get("STATUS_COMPLETED_SUCCESS", 0)
        alert_cov_pct = round((100.0 * completed_alerts / total_alerts), 1) if total_alerts else 0.0
        cases_with_tina = case_cov_counts.get("FULL", 0) + case_cov_counts.get("PARTIAL", 0)
        case_cov_pct = round((100.0 * cases_with_tina / total_cases), 1) if total_cases else 0.0

        evaluable = [
            r
            for r in rows
            if r["close_reason"] in ("MALICIOUS", "NOT_MALICIOUS")
            and r["case_tina_verdict"] in ("MALICIOUS", "NOT_MALICIOUS")
        ]
        matches = [r for r in evaluable if r["case_tina_verdict"] == r["close_reason"]]
        mismatches = [r for r in evaluable if r["case_tina_verdict"] != r["close_reason"]]
        agree_pct = round((100.0 * len(matches) / len(evaluable)), 1) if evaluable else 0.0
        maint_excluded = close_reason_counts.get("MAINTENANCE", 0)

        max_closed_ms = max((r.get("closed_time_ms") or 0.0 for r in rows), default=min_closed_ms)

        emitted_count = 0
        if emit_udm_events and rows:
            try:
                emitted_count = self._emit_udm_events(rows, namespace=udm_namespace, min_closed_ms=min_closed_ms)
            except Exception as emit_exc:
                logger.warning("UDM event emission skipped due to error: %s", emit_exc)

        result: Dict[str, Any] = {
            "status": "SUCCESS",
            "last_synced_utc": refreshed_at_str,
            "lookback_hours": lookback_hours,
            "total_cases": total_cases,
            "total_alerts": total_alerts,
            "alert_coverage_pct": alert_cov_pct,
            "case_coverage_pct": case_cov_pct,
            "evaluable_cases": len(evaluable),
            "matches": len(matches),
            "mismatches": len(mismatches),
            "agreement_pct": agree_pct,
            "maintenance_excluded": maint_excluded,
            "udm_events_emitted": emitted_count,
            "max_closed_ms": max_closed_ms,
            "by_close_reason": dict(close_reason_counts),
            "by_closer": dict(closer_counts),
            "by_agreement": dict(agreement_counts),
        }

        if not sync_dashboard:
            return result

        # Build Native Dashboard Markdown & Live UDM KPI tiles
        banner_md = "\n".join(
            [
                f"# {dashboard_title}",
                (
                    f"**Window:** `Last {lookback_hours:g}h` &nbsp;|&nbsp; "
                    f"**Alert TINA Coverage:** `{completed_alerts}/{total_alerts}` (**{alert_cov_pct}%**) &nbsp;|&nbsp; "
                    f"**Case TINA Coverage:** `{cases_with_tina}/{total_cases}` (**{case_cov_pct}%**) &nbsp;|&nbsp; "
                    f"**Verdict Agreement:** `{len(matches)}/{len(evaluable)}` (**{agree_pct}%**) &nbsp;|&nbsp; "
                    f"**Maintenance Excluded:** `{maint_excluded}` &nbsp;|&nbsp; "
                    f"**Synced:** `{refreshed_at_str}`"
                ),
            ]
        )

        left_lines = [
            f"## Coverage & Verdict Breakdown ({lookback_hours:g}h Window)",
            "### By SOAR Environment",
            "| Environment | Closed Cases | Case TINA Coverage | Verdict Agreement | Maint Excluded |",
            "| :--- | :---: | :---: | :---: | :---: |",
        ]
        by_env: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for r in rows:
            by_env[r["environment"]].append(r)
        for env, erows in sorted(by_env.items()):
            e_cov = sum(1 for r in erows if r["tina_coverage"] != "NONE")
            e_eval = [
                r
                for r in erows
                if r["close_reason"] in ("MALICIOUS", "NOT_MALICIOUS")
                and r["case_tina_verdict"] in ("MALICIOUS", "NOT_MALICIOUS")
            ]
            e_match = sum(1 for r in e_eval if r["case_tina_verdict"] == r["close_reason"])
            e_maint = sum(1 for r in erows if r["close_reason"] == "MAINTENANCE")
            e_pct = f"{(100.0 * e_match / len(e_eval)):.0f}%" if e_eval else "N/A"
            left_lines.append(
                f"| **{env}** | {len(erows)} | `{e_cov}/{len(erows)}` | `{e_match}/{len(e_eval)}` (**{e_pct}**) | {e_maint} |"
            )

        left_lines.extend(
            [
                "",
                "### By Closure Source & Reason",
                "| Closer Type | Cases |",
                "| :--- | :---: |",
            ]
        )
        for closer, cnt in closer_counts.most_common():
            left_lines.append(f"| {closer} | **{cnt}** |")

        left_lines.extend(
            [
                "",
                "### Case-Level TINA Coverage Distribution",
                f"- **FULL** (all alerts investigated): `{case_cov_counts.get('FULL', 0)}`",
                f"- **PARTIAL** (some alerts investigated): `{case_cov_counts.get('PARTIAL', 0)}`",
                f"- **NONE** (no completed TINA run): `{case_cov_counts.get('NONE', 0)}`",
            ]
        )
        left_md = "\n".join(left_lines)

        right_lines = [
            f"## Verdict Disagreements ({len(mismatches)} in Window)",
            "| Case | Environment | TINA Verdict (Confidence) | Closed As (Closer) | Rule / Display Name |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
        if mismatches:
            for r in mismatches[:15]:
                conf_s = ",".join(r["tina_confidences"]) or "N/A"
                right_lines.append(
                    f"| `#{r['case_id']}` | {r['environment']} | `{r['case_tina_verdict']}` (`{conf_s}`) | "
                    f"`{r['close_reason']}` ({r['closer_type']}) | {r['display_name'][:65]} |"
                )
        else:
            right_lines.append("| *None* | - | - | - | 100% agreement across evaluable closed cases |")

        right_lines.extend(
            [
                "",
                "### Audit Methodology",
                "- Joins each closed SOAR case's `CASE_CLOSED` wall record with alert-level TINA investigations via `ticketId` (`de_*`).",
                "- Excludes `Moved Alert` merge shells and separates `MAINTENANCE` closures from the accuracy denominator.",
                f"- Emits structured UDM audit records (`product_event_type = \"{AUDIT_EVENT_TYPE}\"`, namespace `{udm_namespace}`) for long-term trend queries.",
            ]
        )
        right_md = "\n".join(right_lines)

        def _kpi_vis(field: str) -> Dict[str, Any]:
            return {
                "series": [
                    {
                        "seriesType": "TEXT",
                        "field": field,
                        "metricTrendConfig": {
                            "metricFormat": "METRIC_FORMAT_PLAIN_TEXT",
                            "showMetricTrend": False,
                        },
                    }
                ],
                "groupingType": "Off",
            }

        lookback_days_str = str(max(1, int(round(lookback_hours / 24.0))))
        desired_tiles: List[Dict[str, Any]] = [
            {
                "display_name": "TINA Closure Accuracy Banner",
                "tile_type": "TILE_TYPE_MARKDOWN",
                "start_x": 0,
                "start_y": 0,
                "span_x": 96,
                "span_y": 5,
                "visualization": {
                    "markdown": {
                        "content": banner_md,
                        "properties": {"backgroundColor": "transparent"},
                    }
                },
            },
            {
                "display_name": "Audited Closed Cases (UDM)",
                "tile_type": "TILE_TYPE_VISUALIZATION",
                "start_x": 0,
                "start_y": 5,
                "span_x": 32,
                "span_y": 11,
                "data_sources": ["UDM"],
                "time_unit": "DAY",
                "time_value": lookback_days_str,
                "query": f'metadata.product_event_type = "{AUDIT_EVENT_TYPE}"\noutcome:\n  $audited_cases = count(metadata.id)',
                "visualization": _kpi_vis("audited_cases"),
            },
            {
                "display_name": "TINA Verdict Matches (UDM)",
                "tile_type": "TILE_TYPE_VISUALIZATION",
                "start_x": 32,
                "start_y": 5,
                "span_x": 32,
                "span_y": 11,
                "data_sources": ["UDM"],
                "time_unit": "DAY",
                "time_value": lookback_days_str,
                "query": f'metadata.product_event_type = "{AUDIT_EVENT_TYPE}"\nsecurity_result.summary = /^MATCH_/\noutcome:\n  $verdict_matches = count(metadata.id)',
                "visualization": _kpi_vis("verdict_matches"),
            },
            {
                "display_name": "TINA Verdict Mismatches (UDM)",
                "tile_type": "TILE_TYPE_VISUALIZATION",
                "start_x": 64,
                "start_y": 5,
                "span_x": 32,
                "span_y": 11,
                "data_sources": ["UDM"],
                "time_unit": "DAY",
                "time_value": lookback_days_str,
                "query": f'metadata.product_event_type = "{AUDIT_EVENT_TYPE}"\nsecurity_result.summary = /^MISMATCH_/\noutcome:\n  $verdict_mismatches = count(metadata.id)',
                "visualization": _kpi_vis("verdict_mismatches"),
            },
            {
                "display_name": "TINA Coverage & Agreement Breakdown",
                "tile_type": "TILE_TYPE_MARKDOWN",
                "start_x": 0,
                "start_y": 16,
                "span_x": 48,
                "span_y": 34,
                "visualization": {
                    "markdown": {
                        "content": left_md,
                        "properties": {"backgroundColor": "transparent"},
                    }
                },
            },
            {
                "display_name": "TINA vs. Case Closure Disagreements",
                "tile_type": "TILE_TYPE_MARKDOWN",
                "start_x": 48,
                "start_y": 16,
                "span_x": 48,
                "span_y": 34,
                "visualization": {
                    "markdown": {
                        "content": right_md,
                        "properties": {"backgroundColor": "transparent"},
                    }
                },
            },
        ]

        search_wf = SearchDashboardsWorkflow(self.adapter)
        get_wf = GetDashboardDetailWorkflow(self.adapter)
        create_wf = CreateDashboardWorkflow(self.adapter)
        update_dash_wf = UpdateDashboardWorkflow(self.adapter)
        add_chart_wf = AddDashboardChartWorkflow(self.adapter)
        update_chart_wf = UpdateDashboardChartWorkflow(self.adapter)

        target_dash_id = dashboard_id
        existing_detail = None
        action_taken = "UPDATED"

        if target_dash_id:
            try:
                existing_detail = get_wf.execute(target_dash_id, include_queries=False)
                target_dash_id = existing_detail.summary.id
            except Exception:
                existing_detail = None

        if existing_detail is None:
            batch = search_wf.execute(DashboardSearchQuery(query=dashboard_title, limit=50))
            for s in batch.dashboards:
                if s.display_name.strip().lower() == dashboard_title.strip().lower() and s.type.upper() == "CUSTOM":
                    target_dash_id = s.id
                    existing_detail = get_wf.execute(target_dash_id, include_queries=False)
                    break

        description_text = (
            f"Automated Gemini TINA investigation coverage and closed-case verdict agreement audit "
            f"(Last {lookback_hours:g}h). Last synced: {refreshed_at_str}."
        )

        if existing_detail is None:
            created_summary = create_wf.execute(
                display_name=dashboard_title,
                description=description_text,
                dashboard_type="CUSTOM",
            )
            target_dash_id = created_summary.id
            action_taken = "CREATED"
            existing_charts_by_name: Dict[str, Any] = {}
        else:
            existing_charts_by_name = {c.display_name: c for c in existing_detail.charts}

        synced_tiles: List[Dict[str, Any]] = []
        chart_layout_entries: List[Dict[str, Any]] = []

        for spec in desired_tiles:
            t_name = spec["display_name"]
            existing_chart = existing_charts_by_name.get(t_name)
            layout_obj = {
                "startX": int(spec["start_x"]),
                "startY": int(spec["start_y"]),
                "spanX": int(spec["span_x"]),
                "spanY": int(spec["span_y"]),
            }
            if existing_chart is not None:
                chart_id_val = existing_chart.id
                full_chart_res_name = existing_chart.name
                if spec["tile_type"] == "TILE_TYPE_MARKDOWN":
                    update_chart_wf.execute(
                        chart_id=chart_id_val,
                        display_name=t_name,
                        visualization=spec["visualization"],
                    )
                    op_label = "UPDATED"
                else:
                    op_label = "UNCHANGED"
                synced_tiles.append(
                    {
                        "display_name": t_name,
                        "chart_id": chart_id_val,
                        "tile_type": spec["tile_type"],
                        "operation": op_label,
                    }
                )
            else:
                add_res = add_chart_wf.execute(
                    dashboard_id=target_dash_id,
                    display_name=t_name,
                    tile_type=spec["tile_type"],
                    visualization=spec["visualization"],
                    data_sources=spec.get("data_sources"),
                    query=spec.get("query"),
                    time_unit=spec.get("time_unit", "DAY"),
                    time_value=spec.get("time_value", lookback_days_str),
                    start_x=spec["start_x"],
                    start_y=spec["start_y"],
                    span_x=spec["span_x"],
                    span_y=spec["span_y"],
                )
                new_chart_id = ""
                full_chart_res_name = ""
                if isinstance(add_res, dict):
                    dc = add_res.get("dashboardChart", {})
                    if isinstance(dc, dict) and dc.get("name"):
                        full_chart_res_name = dc["name"]
                        new_chart_id = full_chart_res_name.split("/")[-1]
                synced_tiles.append(
                    {
                        "display_name": t_name,
                        "chart_id": new_chart_id,
                        "tile_type": spec["tile_type"],
                        "operation": "ADDED",
                    }
                )

            if full_chart_res_name:
                chart_layout_entries.append(
                    {
                        "dashboardChart": full_chart_res_name,
                        "chartLayout": layout_obj,
                    }
                )

        try:
            update_dash_wf.execute(
                dashboard_id=target_dash_id,
                display_name=dashboard_title,
                description=description_text,
                charts=chart_layout_entries if chart_layout_entries else None,
            )
        except Exception as layout_exc:
            logger.warning("Failed to patch TINA closure dashboard layout: %s", layout_exc)

        result["action"] = action_taken
        result["dashboard_id"] = target_dash_id
        result["dashboard_title"] = dashboard_title
        result["tiles"] = synced_tiles
        return result
