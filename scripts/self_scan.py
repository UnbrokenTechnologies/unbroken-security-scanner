"""Run Unbroken Security Scanner against its own repository (self-assessment)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from backend.config import BASE_DIR
from backend.scanner_adapters.bandit_adapter import BanditAdapter
from backend.scanner_engine.analyzers.sast_analyzer import run_builtin_sast_scan
from backend.scanner_engine.analyzers.sca_analyzer import run_builtin_sca_scan
from backend.scanner_engine.analyzers.secrets_analyzer import run_builtin_secrets_scan
from backend.scanner_engine.scoring import compute_security_score


async def main() -> None:
    exclusions = ["tests", "fixtures", ".venv", "node_modules", ".next", "data"]
    sec_res = run_builtin_secrets_scan(BASE_DIR, exclusions=exclusions)
    sast_res = run_builtin_sast_scan(BASE_DIR, exclusions=exclusions)
    sca_res = await run_builtin_sca_scan(BASE_DIR, offline=True, exclusions=exclusions)
    bandit_res = await BanditAdapter().run(BASE_DIR / "backend", {"timeout_seconds": 120})

    jobs = [sec_res, sast_res, sca_res, bandit_res]
    all_findings = []
    for j in jobs:
        for f in j.findings:
            all_findings.append(
                {
                    "id": f.compute_fingerprint(),
                    "category": f.category,
                    "severity": f.severity,
                    "status": "open",
                    "confidence": f.confidence,
                    "title": f.title,
                    "file": f.locations[0].file_path if f.locations else "",
                }
            )
    score = compute_security_score(jobs, all_findings)
    print(
        json.dumps(
            {
                "self_scan_summary": {
                    "jobs": [{ "scanner": j.scanner_name, "status": j.status, "findings": len(j.findings), "passed": j.checks_passed, "failed": j.checks_failed } for j in jobs],
                    "assessment_score": score.assessment_score,
                    "scan_coverage": score.scan_coverage,
                    "release_gate_status": score.release_gate_status,
                    "findings": all_findings,
                }
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    asyncio.run(main())
