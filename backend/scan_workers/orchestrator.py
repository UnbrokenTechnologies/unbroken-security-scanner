"""Scan Execution Engine: job queue, concurrency limits, timeouts, cancellation, normalization, regression diff, and compliance mapping."""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import WebSocket

from backend.config import Settings
from backend.database.db import DatabaseManager
from backend.scanner_adapters.external_adapters import get_all_adapters
from backend.scanner_engine.analyzers.mobile_windows_analyzer import run_mobile_static_scan, run_windows_binary_static_scan
from backend.scanner_engine.analyzers.payment_erp_analyzer import run_payment_erp_scan
from backend.scanner_engine.analyzers.sast_analyzer import run_builtin_sast_scan
from backend.scanner_engine.analyzers.sca_analyzer import run_builtin_sca_scan
from backend.scanner_engine.analyzers.secrets_analyzer import run_builtin_secrets_scan
from backend.scanner_engine.analyzers.supabase_db_analyzer import run_supabase_database_audit
from backend.scanner_engine.analyzers.web_api_analyzer import analyze_api_specifications, run_web_passive_scan
from backend.scanner_engine.models import NormalizedFinding, ScannerExecutionResult
from backend.scanner_engine.scoring import compute_security_score
from backend.security.redaction import redact_secrets


class ScanWebSocketManager:
    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = {}

    async def connect(self, scan_id: str, ws: WebSocket) -> None:
        await ws.accept()
        self._connections.setdefault(scan_id, set()).add(ws)

    def disconnect(self, scan_id: str, ws: WebSocket) -> None:
        if scan_id in self._connections:
            self._connections[scan_id].discard(ws)

    async def broadcast(self, scan_id: str, payload: dict[str, Any]) -> None:
        conns = list(self._connections.get(scan_id, set()))
        for ws in conns:
            try:
                await ws.send_json(payload)
            except Exception:
                self.disconnect(scan_id, ws)


class ScanOrchestrator:
    def __init__(self, settings: Settings, db: DatabaseManager) -> None:
        self.settings = settings
        self.db = db
        self.ws_manager = ScanWebSocketManager()
        self._tasks: dict[str, asyncio.Task] = {}
        self._cancelled: set[str] = set()

    def is_cancelled(self, scan_id: str) -> bool:
        return scan_id in self._cancelled

    async def cancel_scan(self, scan_id: str) -> bool:
        self._cancelled.add(scan_id)
        task = self._tasks.get(scan_id)
        if task and not task.done():
            task.cancel()
        conn = await self.db.connect()
        try:
            await conn.execute(
                "UPDATE scans SET status = 'cancelled', current_stage = 'cancelled', completed_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ? AND status IN ('queued','running')",
                (scan_id,),
            )
            await conn.commit()
        finally:
            await conn.close()
        await self._emit_event(scan_id, "warning", "cancelled", "Scan cancelled by operator.")
        return True

    async def start_scan(self, scan_id: str, options: dict[str, Any]) -> None:
        task = asyncio.create_task(self._run_scan(scan_id, options))
        self._tasks[scan_id] = task

    async def _emit_event(self, scan_id: str, level: str, stage: str, message: str, payload: dict[str, Any] | None = None) -> None:
        conn = await self.db.connect()
        try:
            await conn.execute(
                "INSERT INTO scan_events (scan_id, level, stage, message, payload_json) VALUES (?, ?, ?, ?, ?)",
                (scan_id, level, stage, message, json.dumps(payload or {})),
            )
            await conn.commit()
        finally:
            await conn.close()
        await self.ws_manager.broadcast(
            scan_id,
            {
                "type": "scan_event",
                "scan_id": scan_id,
                "level": level,
                "stage": stage,
                "message": message,
                "payload": payload or {},
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )

    async def _update_progress(self, scan_id: str, progress: float, stage: str) -> None:
        conn = await self.db.connect()
        try:
            await conn.execute(
                "UPDATE scans SET progress_percent = ?, current_stage = ? WHERE id = ?",
                (round(progress, 1), stage, scan_id),
            )
            await conn.commit()
        finally:
            await conn.close()
        await self.ws_manager.broadcast(
            scan_id,
            {"type": "progress", "scan_id": scan_id, "progress_percent": round(progress, 1), "stage": stage},
        )

    async def _run_scan(self, scan_id: str, options: dict[str, Any]) -> None:
        conn = await self.db.connect()
        try:
            await conn.execute(
                "UPDATE scans SET status = 'running', current_stage = 'initializing', started_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?",
                (scan_id,),
            )
            await conn.commit()

            cur = await conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
            scan_row = await cur.fetchone()
            cur = await conn.execute("SELECT * FROM projects WHERE id = ?", (scan_row["project_id"],))
            project_row = await cur.fetchone()
            cur = await conn.execute(
                "SELECT * FROM project_sources WHERE project_id = ? ORDER BY created_at DESC LIMIT 1",
                (scan_row["project_id"],),
            )
            source_row = await cur.fetchone()
        finally:
            await conn.close()

        project_id = project_row["id"]
        exclusions = json.loads(project_row["exclusions_json"] or "[]")
        enabled_modules = set(options.get("modules") or ["secrets", "dependencies", "source_code", "configuration"])
        enabled_scanners = set(options.get("scanners") or [])
        offline = bool(options.get("offline", False))
        timeout_sec = int(options.get("timeout_seconds") or self.settings.scanner_timeout_seconds)
        workspace_path_str = source_row["local_workspace_path"] if source_row else None
        target_url = options.get("target_url") or (source_row["location"] if source_row and source_row["source_type"] in ("live_url", "localhost_url") else None)
        allow_private = bool(options.get("allow_private", self.settings.allow_private_network_targets))
        if source_row and source_row["source_type"] == "localhost_url":
            allow_private = True

        await self._emit_event(scan_id, "info", "initializing", f"Starting {scan_row['mode']} scan for project '{project_row['name']}'.")

        sem = asyncio.Semaphore(max(1, self.settings.max_concurrent_scanners))
        job_results: list[ScannerExecutionResult] = []
        extra_artifacts: dict[str, Any] = {}

        async def run_unit(label: str, coro_fn):
            if self.is_cancelled(scan_id):
                return
            async with sem:
                if self.is_cancelled(scan_id):
                    return
                await self._emit_event(scan_id, "info", label, f"Executing {label}...")
                try:
                    res = await asyncio.wait_for(coro_fn(), timeout=timeout_sec)
                    job_results.append(res)
                    await self._emit_event(
                        scan_id,
                        "info" if res.status in ("completed", "skipped") else "warning",
                        label,
                        f"{res.scanner_name} finished with status={res.status} ({len(res.findings)} findings).",
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    job_results.append(
                        ScannerExecutionResult(
                            scanner_name=label,
                            module_name=label,
                            status="failed",
                            checks_untested=1,
                            error_message=str(exc),
                        )
                    )
                    await self._emit_event(scan_id, "error", label, f"{label} failed: {exc}")

        try:
            tasks = []
            ws_path = Path(workspace_path_str) if workspace_path_str else None
            has_fs = bool(ws_path and ws_path.exists())

            if has_fs and ws_path is not None:
                if "secrets" in enabled_modules and (not enabled_scanners or "builtin-secrets" in enabled_scanners):
                    tasks.append(run_unit("secrets", lambda: asyncio.to_thread(run_builtin_secrets_scan, ws_path, exclusions)))
                if ("source_code" in enabled_modules or "configuration" in enabled_modules or "infrastructure" in enabled_modules) and (not enabled_scanners or "builtin-sast" in enabled_scanners):
                    tasks.append(run_unit("source_code", lambda: asyncio.to_thread(run_builtin_sast_scan, ws_path, exclusions)))
                if "dependencies" in enabled_modules and (not enabled_scanners or "builtin-sca" in enabled_scanners):
                    tasks.append(run_unit("dependencies", lambda: run_builtin_sca_scan(ws_path, offline=offline, exclusions=exclusions)))
                if ("supabase" in enabled_modules or "database" in enabled_modules):
                    async def _supa():
                        out = await asyncio.to_thread(run_supabase_database_audit, ws_path, exclusions)
                        extra_artifacts["supabase"] = {"tables": out["tables"], "permission_matrix": out["permission_matrix"]}
                        return out["result"]
                    tasks.append(run_unit("supabase", _supa))
                if "api" in enabled_modules:
                    async def _api():
                        out = await asyncio.to_thread(analyze_api_specifications, ws_path, exclusions)
                        extra_artifacts["api_inventory"] = out["inventory"]
                        return out["result"]
                    tasks.append(run_unit("api", _api))
                if "mobile" in enabled_modules:
                    tasks.append(run_unit("mobile", lambda: asyncio.to_thread(run_mobile_static_scan, ws_path, exclusions)))
                if "windows" in enabled_modules:
                    tasks.append(run_unit("windows", lambda: asyncio.to_thread(run_windows_binary_static_scan, ws_path, exclusions)))
                if "payment" in enabled_modules or "erp" in enabled_modules:
                    async def _pe():
                        out = await asyncio.to_thread(run_payment_erp_scan, ws_path, exclusions)
                        extra_artifacts["payment_checklist"] = out["payment_checklist"]
                        extra_artifacts["erp_checklist"] = out["erp_checklist"]
                        job_results.append(out["erp_result"])
                        return out["payment_result"]
                    tasks.append(run_unit("payment_erp", _pe))

                # External adapters explicitly enabled & available (never block if unavailable, mark unsupported cleanly)
                adapters = get_all_adapters()
                for adapter_name, adapter in adapters.items():
                    if enabled_scanners and adapter_name not in enabled_scanners:
                        continue
                    # Run external adapters whose module matches enabled modules
                    if adapter.module_name in enabled_modules or (adapter_name == "bandit" and "source_code" in enabled_modules):
                        async def _run_ext(ad=adapter):
                            det = await ad.detect()
                            if det["status"] != "available":
                                return ScannerExecutionResult(
                                    scanner_name=ad.name,
                                    module_name=ad.module_name,
                                    status="unsupported",
                                    checks_untested=1,
                                    checks_unsupported=1,
                                    error_message=f"{ad.name} is not installed on this system.",
                                )
                            return await ad.run(ws_path, {"offline": offline, "timeout_seconds": timeout_sec})
                        tasks.append(run_unit(f"adapter:{adapter_name}", _run_ext))

            if target_url and ("web_passive" in enabled_modules or "api" in enabled_modules):
                tasks.append(
                    run_unit(
                        "web_passive",
                        lambda: run_web_passive_scan(target_url, allow_private=allow_private, auth_headers=options.get("auth_headers")),
                    )
                )

            await self._update_progress(scan_id, 20.0, "running_scanners")
            if tasks:
                await asyncio.gather(*tasks)

            if self.is_cancelled(scan_id):
                return

            await self._update_progress(scan_id, 75.0, "normalizing_and_scoring")

            # Persist scan jobs and deduplicated findings
            conn = await self.db.connect()
            try:
                all_findings_dicts: list[dict[str, Any]] = []
                seen_fps: set[str] = set()

                for jr in job_results:
                    job_id = f"job-{uuid.uuid4().hex[:12]}"
                    await conn.execute(
                        """
                        INSERT INTO scan_jobs (
                            id, scan_id, scanner_name, module_name, status, scanner_version, db_version,
                            duration_ms, checks_applicable, checks_passed, checks_failed, checks_untested,
                            checks_unsupported, error_message, raw_output_redacted,
                            started_at, completed_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                        """,
                        (
                            job_id,
                            scan_id,
                            jr.scanner_name,
                            jr.module_name,
                            jr.status,
                            jr.scanner_version,
                            jr.db_version,
                            jr.duration_ms,
                            jr.checks_applicable,
                            jr.checks_passed,
                            jr.checks_failed,
                            jr.checks_untested,
                            jr.checks_unsupported,
                            jr.error_message,
                            redact_secrets(jr.raw_output_redacted),
                        ),
                    )

                    for nf in jr.findings:
                        fp = nf.compute_fingerprint()
                        if fp in seen_fps:
                            continue
                        seen_fps.add(fp)
                        vuln_id = f"vuln-{uuid.uuid4().hex[:12]}"
                        await conn.execute(
                            """
                            INSERT INTO vulnerabilities (
                                id, project_id, scan_id, fingerprint, title, description, category, module,
                                scanner_name, rule_id, severity, cvss_score, cvss_vector, cwe_id, cve_id,
                                owasp_category, status, confidence, remediation_summary, business_impact, regression_state
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, 'new')
                            """,
                            (
                                vuln_id,
                                project_id,
                                scan_id,
                                fp,
                                nf.title,
                                nf.description,
                                nf.category,
                                nf.module,
                                nf.scanner_name,
                                nf.rule_id,
                                nf.severity,
                                nf.cvss_score,
                                nf.cvss_vector,
                                nf.cwe_id,
                                nf.cve_id,
                                nf.owasp_category,
                                nf.confidence,
                                nf.remediation_summary,
                                nf.business_impact,
                            ),
                        )
                        for loc in nf.locations:
                            await conn.execute(
                                """
                                INSERT INTO affected_files (id, vulnerability_id, file_path, start_line, end_line, symbol_name, snippet_redacted)
                                VALUES (?, ?, ?, ?, ?, ?, ?)
                                """,
                                (
                                    f"af-{uuid.uuid4().hex[:12]}",
                                    vuln_id,
                                    loc.file_path,
                                    loc.start_line,
                                    loc.end_line,
                                    loc.symbol_name,
                                    redact_secrets(loc.snippet_redacted or ""),
                                ),
                            )
                        if nf.evidence_redacted:
                            await conn.execute(
                                """
                                INSERT INTO vulnerability_evidence (id, vulnerability_id, evidence_type, redacted_content)
                                VALUES (?, ?, ?, ?)
                                """,
                                (f"ev-{uuid.uuid4().hex[:12]}", vuln_id, nf.evidence_type, redact_secrets(nf.evidence_redacted)),
                            )
                        if nf.proposed_fix_original and nf.proposed_fix_replacement and nf.locations:
                            orig = nf.proposed_fix_original
                            repl = nf.proposed_fix_replacement
                            diff = f"--- a/{nf.locations[0].file_path}\n+++ b/{nf.locations[0].file_path}\n-{orig}\n+{repl}\n"
                            await conn.execute(
                                """
                                INSERT INTO remediation_patches (id, vulnerability_id, file_path, original_code, proposed_code, unified_diff, source, confidence)
                                VALUES (?, ?, ?, ?, ?, ?, 'deterministic', ?)
                                """,
                                (f"patch-{uuid.uuid4().hex[:12]}", vuln_id, nf.locations[0].file_path, orig, repl, diff, nf.confidence),
                            )

                        all_findings_dicts.append(
                            {
                                "id": vuln_id,
                                "fingerprint": fp,
                                "category": nf.category,
                                "severity": nf.severity,
                                "status": "open",
                                "confidence": nf.confidence,
                                "owasp_category": nf.owasp_category,
                                "cwe_id": nf.cwe_id,
                            }
                        )

                # Regression comparison if baseline_scan_id is present
                regression_summary = None
                baseline_id = scan_row["baseline_scan_id"]
                if baseline_id:
                    cur = await conn.execute("SELECT fingerprint, title, severity, status FROM vulnerabilities WHERE scan_id = ?", (baseline_id,))
                    base_rows = await cur.fetchall()
                    base_fps = {r["fingerprint"]: dict(r) for r in base_rows}
                    new_fps = set()
                    existing_fps = set()
                    reopened_fps = set()
                    for fd in all_findings_dicts:
                        fp = fd["fingerprint"]
                        if fp not in base_fps:
                            new_fps.add(fp)
                            state = "new"
                        elif base_fps[fp]["status"] == "resolved":
                            reopened_fps.add(fp)
                            state = "reopened"
                        else:
                            existing_fps.add(fp)
                            state = "existing"
                        await conn.execute("UPDATE vulnerabilities SET regression_state = ? WHERE id = ?", (state, fd["id"]))
                    resolved_in_new = [v for k, v in base_fps.items() if k not in {f["fingerprint"] for f in all_findings_dicts}]
                    regression_summary = {
                        "baseline_scan_id": baseline_id,
                        "new_count": len(new_fps),
                        "existing_count": len(existing_fps),
                        "reopened_count": len(reopened_fps),
                        "resolved_count": len(resolved_in_new),
                    }

                # Compute Security Score
                score_obj = compute_security_score(job_results=job_results, findings=all_findings_dicts)
                await conn.execute(
                    """
                    INSERT INTO security_scores (
                        id, scan_id, project_id, assessment_score, scan_coverage, evidence_confidence,
                        remediation_progress, is_provisional, release_gate_status, release_gate_reasons_json,
                        category_breakdown_json, disclaimer
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"score-{uuid.uuid4().hex[:12]}",
                        scan_id,
                        project_id,
                        score_obj.assessment_score,
                        score_obj.scan_coverage,
                        score_obj.evidence_confidence,
                        score_obj.remediation_progress,
                        1 if score_obj.is_provisional else 0,
                        score_obj.release_gate_status,
                        json.dumps(score_obj.release_gate_reasons),
                        json.dumps([b.model_dump() for b in score_obj.category_breakdown]),
                        score_obj.disclaimer,
                    ),
                )

                # Update compliance assessments
                await self._update_compliance(conn, project_id, scan_id, all_findings_dicts)

                # Determine final scan status honestly
                failed_jobs = [j for j in job_results if j.status == "failed"]
                completed_jobs = [j for j in job_results if j.status == "completed"]
                if not completed_jobs and failed_jobs:
                    final_status = "failed"
                elif failed_jobs:
                    final_status = "partial_failure"
                else:
                    final_status = "completed"

                summary_payload = {
                    "total_findings": len(all_findings_dicts),
                    "by_severity": {
                        s: sum(1 for f in all_findings_dicts if f["severity"] == s)
                        for s in ("critical", "high", "medium", "low", "info")
                    },
                    "jobs_completed": len(completed_jobs),
                    "jobs_failed": len(failed_jobs),
                    "jobs_unsupported": sum(1 for j in job_results if j.status == "unsupported"),
                    "jobs_skipped": sum(1 for j in job_results if j.status == "skipped"),
                    "regression": regression_summary,
                    "artifacts": extra_artifacts,
                }
                await conn.execute(
                    """
                    UPDATE scans SET status = ?, progress_percent = 100.0, current_stage = 'completed',
                    completed_at = strftime('%Y-%m-%dT%H:%M:%fZ','now'), summary_json = ?
                    WHERE id = ?
                    """,
                    (final_status, json.dumps(summary_payload), scan_id),
                )

                # Create notification if critical/high found or completed
                crit_cnt = summary_payload["by_severity"]["critical"]
                high_cnt = summary_payload["by_severity"]["high"]
                notif_sev = "critical" if crit_cnt > 0 else ("high" if high_cnt > 0 else "info")
                await conn.execute(
                    "INSERT INTO notifications (id, channel, severity, title, message, metadata_json) VALUES (?, 'in_app', ?, ?, ?, ?)",
                    (
                        f"notif-{uuid.uuid4().hex[:12]}",
                        notif_sev,
                        f"Scan {final_status}: {project_row['name']}",
                        f"Found {len(all_findings_dicts)} findings (Critical: {crit_cnt}, High: {high_cnt}). Score: {score_obj.assessment_score if score_obj.assessment_score is not None else 'Insufficient Evidence'}.",
                        json.dumps({"scan_id": scan_id, "project_id": project_id}),
                    ),
                )
                await conn.commit()
            finally:
                await conn.close()

            await self._emit_event(scan_id, "info", "completed", f"Scan finished with status '{final_status}'.")
            await self.ws_manager.broadcast(scan_id, {"type": "scan_finished", "scan_id": scan_id, "status": final_status})
        except asyncio.CancelledError:
            await self._emit_event(scan_id, "warning", "cancelled", "Scan task cancelled.")
        except Exception as exc:
            conn = await self.db.connect()
            try:
                await conn.execute(
                    "UPDATE scans SET status = 'failed', current_stage = 'failed', error_summary = ?, completed_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?",
                    (str(exc), scan_id),
                )
                await conn.commit()
            finally:
                await conn.close()
            await self._emit_event(scan_id, "error", "failed", f"Scan failed unexpectedly: {exc}")

    async def _update_compliance(self, conn, project_id: str, scan_id: str, findings: list[dict[str, Any]]) -> None:
        cur = await conn.execute("SELECT id, framework_id, control_code FROM compliance_controls")
        controls = await cur.fetchall()
        await conn.execute("DELETE FROM compliance_assessments WHERE project_id = ? AND scan_id = ?", (project_id, scan_id))

        for ctrl in controls:
            code = ctrl["control_code"]
            fw_id = ctrl["framework_id"]
            linked = []
            for f in findings:
                ow = f.get("owasp_category") or ""
                cat = f.get("category") or ""
                if code == ow or (code.startswith("PCI-3.5") and "card" in str(f).lower()) or (code == "A.8.24" and cat == "secret") or (code == "CC6.1" and cat in ("auth_authz", "database")):
                    linked.append(f["id"])
            status = "failed" if linked else "requires_manual_review"
            evidence = (
                f"{len(linked)} automated finding(s) mapped to {code}."
                if linked
                else "No automated violations mapped to this control; manual review required before claiming compliance."
            )
            await conn.execute(
                """
                INSERT INTO compliance_assessments (id, project_id, scan_id, framework_id, control_id, status, evidence_summary, linked_vulnerability_ids_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (f"ca-{uuid.uuid4().hex[:12]}", project_id, scan_id, fw_id, ctrl["id"], status, evidence, json.dumps(linked)),
            )
