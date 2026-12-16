"""Integration tests for Built-in Scanners, Bandit Adapter, Supabase/API/Mobile/Windows Analyzers, and Reports."""

from __future__ import annotations

import json
import struct
from pathlib import Path
import pytest

from backend.reports.generator import export_report
from backend.scanner_adapters.bandit_adapter import BanditAdapter
from backend.scanner_engine.analyzers.mobile_windows_analyzer import inspect_pe_headers, run_windows_binary_static_scan
from backend.scanner_engine.analyzers.sast_analyzer import run_builtin_sast_scan
from backend.scanner_engine.analyzers.sca_analyzer import generate_cyclonedx_sbom, generate_spdx_sbom, run_builtin_sca_scan
from backend.scanner_engine.analyzers.secrets_analyzer import run_builtin_secrets_scan
from backend.scanner_engine.analyzers.supabase_db_analyzer import run_supabase_database_audit
from backend.scanner_engine.analyzers.web_api_analyzer import analyze_api_specifications


FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "vulnerable_app"


@pytest.mark.asyncio
async def test_scanners_detect_fixture_vulnerabilities():
    sec = run_builtin_secrets_scan(FIXTURE_DIR)
    assert sec.status == "completed"
    assert any(f.rule_id == "SEC-AWS-KEY" for f in sec.findings)

    sast = run_builtin_sast_scan(FIXTURE_DIR)
    assert sast.status == "completed"
    rules = {f.rule_id for f in sast.findings}
    assert "SAST-PY-SHELL-TRUE" in rules
    assert "SAST-PY-YAML-LOAD" in rules
    assert "SAST-SQL-STRING-CONCAT" in rules
    assert "INFRA-DOCKER-LATEST" in rules

    sca = await run_builtin_sca_scan(FIXTURE_DIR, offline=True)
    assert sca.status == "completed"
    assert any("lodash" in f.title.lower() for f in sca.findings)

    bandit = await BanditAdapter().run(FIXTURE_DIR)
    assert bandit.status == "completed"
    assert len(bandit.findings) >= 1

    supa = run_supabase_database_audit(FIXTURE_DIR)
    supa_rules = {f.rule_id for f in supa["result"].findings}
    assert "SUPA-NO-RLS" in supa_rules
    assert "SUPA-RLS-TRUE" in supa_rules
    assert "SUPA-SECDEF-SEARCHPATH" in supa_rules

    api = analyze_api_specifications(FIXTURE_DIR)
    api_rules = {f.rule_id for f in api["result"].findings}
    assert "API-UNAUTH-MUTATION" in api_rules
    assert "API-EXCESSIVE-DATA" in api_rules
    assert len(api["inventory"]) >= 1


def test_windows_pe_static_inspection_without_execution(tmp_path: Path):
    # Craft minimal valid PE32+ header bytes with ASLR=0, DEP=0, no Authenticode
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x80 + 4, 0x8664)  # x64
    struct.pack_into("<H", buf, 0x80 + 24, 0x20B)  # PE32+
    fake_exe = tmp_path / "sample.exe"
    fake_exe.write_bytes(bytes(buf))

    pe = inspect_pe_headers(fake_exe)
    assert pe["is_pe"] is True
    assert pe["aslr_enabled"] is False
    assert pe["has_authenticode_table"] is False

    res = run_windows_binary_static_scan(tmp_path)
    assert res.status == "completed"
    assert any(f.rule_id == "WIN-UNSIGNED-BINARY" for f in res.findings)


def test_report_exports_all_formats(tmp_path: Path):
    project = {"id": "p1", "name": "Demo App", "slug": "demo-app"}
    source = {"commit_sha": "abc1234", "local_workspace_path": str(FIXTURE_DIR)}
    scan = {"id": "s1", "mode": "quick", "status": "completed"}
    score = {"assessment_score": 68.5, "scan_coverage": 85.0, "release_gate_status": "fail"}
    findings = [
        {
            "id": "v1",
            "title": "SQL Injection",
            "description": "Unsafe SQL concatenation",
            "severity": "critical",
            "cvss_score": 9.1,
            "category": "source_code",
            "scanner_name": "builtin-sast",
            "rule_id": "SAST-SQL",
            "cwe_id": "CWE-89",
            "cve_id": None,
            "owasp_category": "A03:2021",
            "status": "open",
            "remediation_summary": "Use parameterized queries.",
            "affected_files": [{"file_path": "app.py", "start_line": 12}],
        }
    ]
    jobs = [{"scanner_name": "builtin-sast", "module_name": "source_code", "status": "completed", "checks_applicable": 5, "checks_passed": 4, "checks_failed": 1, "checks_untested": 0}]

    for fmt, ext in [("pdf", "pdf"), ("xlsx", "xlsx"), ("csv", "csv"), ("html", "html"), ("json", "json"), ("sarif", "sarif.json"), ("cyclonedx", "cdx.json"), ("spdx", "spdx.json")]:
        out = tmp_path / f"report.{ext}"
        meta = export_report(fmt, out, project, source, scan, score, findings, jobs)
        assert out.exists()
        assert meta["file_size"] > 0
