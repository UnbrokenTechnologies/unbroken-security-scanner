"""Bandit Python SAST scanner adapter."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from backend.scanner_adapters.base import BaseScannerAdapter, find_executable
from backend.scanner_engine.models import AffectedLocation, NormalizedFinding, ScannerExecutionResult


class BanditAdapter(BaseScannerAdapter):
    name = "bandit"
    binary_candidates = ["bandit"]
    version_args = ["--version"]
    module_name = "source_code"

    async def run(self, target_path: Path, config: dict[str, Any] | None = None) -> ScannerExecutionResult:
        exe = find_executable(self.binary_candidates)
        if not exe:
            return self._unavailable_result("Bandit CLI is not installed in PATH or active Python environment.")

        py_files = [p for p in target_path.rglob("*.py") if ".venv" not in p.parts and "node_modules" not in p.parts]
        if not py_files:
            return ScannerExecutionResult(
                scanner_name=self.name,
                module_name=self.module_name,
                status="skipped",
                checks_applicable=0,
                error_message="No Python files found in target workspace.",
            )

        t0 = time.monotonic()
        timeout = int((config or {}).get("timeout_seconds", 300))
        args = [
            exe,
            "-r",
            str(target_path),
            "-f",
            "json",
            "-q",
            "--exclude",
            ".venv,venv,node_modules,.git,dist,build,.next",
        ]
        try:
            rc, out, err = await self._exec(args, timeout=timeout)
        except TimeoutError as exc:
            return ScannerExecutionResult(
                scanner_name=self.name,
                module_name=self.module_name,
                status="failed",
                duration_ms=int((time.monotonic() - t0) * 1000),
                error_message=str(exc),
            )

        duration_ms = int((time.monotonic() - t0) * 1000)
        # Bandit exits 0 (no issues) or 1 (issues found); >1 indicates runtime error
        if rc not in (0, 1) and not out.strip():
            return ScannerExecutionResult(
                scanner_name=self.name,
                module_name=self.module_name,
                status="failed",
                duration_ms=duration_ms,
                error_message=self.redact(err or f"Bandit exited with code {rc}"),
            )

        try:
            data = json.loads(out) if out.strip() else {}
        except json.JSONDecodeError as exc:
            return ScannerExecutionResult(
                scanner_name=self.name,
                module_name=self.module_name,
                status="failed",
                duration_ms=duration_ms,
                raw_output_redacted=self.redact(out[:4000]),
                error_message=f"Failed to parse Bandit JSON output: {exc}",
            )

        sev_map = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
        conf_map = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
        findings: list[NormalizedFinding] = []

        for item in data.get("results", []):
            sev = sev_map.get(str(item.get("issue_severity", "MEDIUM")).upper(), "medium")
            conf = conf_map.get(str(item.get("issue_confidence", "MEDIUM")).upper(), "medium")
            cwe_obj = item.get("issue_cwe") or {}
            cwe_id = f"CWE-{cwe_obj['id']}" if cwe_obj.get("id") else None
            rel_file = str(item.get("filename", ""))
            try:
                rel_file = str(Path(rel_file).resolve().relative_to(target_path.resolve()))
            except Exception:
                pass
            snippet = self.redact(str(item.get("code", "")))
            findings.append(
                NormalizedFinding(
                    title=f"[Bandit {item.get('test_id', '')}] {item.get('test_name', 'Python Security Issue')}",
                    description=str(item.get("issue_text", "")),
                    category="source_code",
                    module="source_code",
                    scanner_name="bandit",
                    rule_id=str(item.get("test_id", "B000")),
                    severity=sev,  # type: ignore[arg-type]
                    cwe_id=cwe_id,
                    owasp_category="A03:2021" if cwe_id in ("CWE-78", "CWE-89", "CWE-94") else "A05:2021",
                    confidence=conf,  # type: ignore[arg-type]
                    remediation_summary=f"Review Bandit rule {item.get('test_id')} ({item.get('more_info', '')}) and replace unsafe construct.",
                    locations=[
                        AffectedLocation(
                            file_path=rel_file,
                            start_line=item.get("line_number"),
                            end_line=item.get("end_col_offset"),
                            snippet_redacted=snippet,
                        )
                    ],
                    evidence_redacted=snippet,
                    evidence_type="code_snippet",
                )
            )

        metrics = data.get("metrics", {}).get("_totals", {})
        loc_count = max(1, int(metrics.get("loc", len(py_files))))
        failed_count = len(findings)
        passed_checks = max(1, len(py_files)) if failed_count == 0 else max(0, len(py_files) - failed_count)

        detect_info = await self.detect()
        return ScannerExecutionResult(
            scanner_name=self.name,
            module_name=self.module_name,
            status="completed",
            scanner_version=detect_info.get("installed_version"),
            duration_ms=duration_ms,
            checks_applicable=max(len(py_files), failed_count),
            checks_passed=passed_checks,
            checks_failed=failed_count,
            findings=findings,
            raw_output_redacted=self.redact(out[:12000]),
        )
