"""Unit tests for Security Scoring Engine and Project Technology Detector."""

from __future__ import annotations

from pathlib import Path

from backend.scanner_engine.detector import detect_technologies
from backend.scanner_engine.models import ScannerExecutionResult
from backend.scanner_engine.scoring import compute_security_score


FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "vulnerable_app"


def test_untested_project_never_gets_perfect_score():
    score = compute_security_score(job_results=[], findings=[])
    assert score.assessment_score is None
    assert score.is_provisional is True
    assert score.scan_coverage == 0.0
    assert score.release_gate_status == "blocked_insufficient_evidence"


def test_skipped_and_untested_checks_never_counted_as_passed():
    jobs = [
        ScannerExecutionResult(
            scanner_name="builtin-sast",
            module_name="source_code",
            status="completed",
            checks_applicable=10,
            checks_passed=2,
            checks_failed=0,
            checks_untested=8,
        )
    ]
    score = compute_security_score(job_results=jobs, findings=[])
    assert score.scan_coverage < 30.0
    assert score.is_provisional is True
    assert score.release_gate_status == "blocked_insufficient_evidence"


def test_critical_finding_fails_release_gate():
    jobs = [
        ScannerExecutionResult(scanner_name="sast", module_name="source_code", status="completed", checks_applicable=10, checks_passed=9, checks_failed=1),
        ScannerExecutionResult(scanner_name="auth", module_name="auth", status="completed", checks_applicable=10, checks_passed=10, checks_failed=0),
        ScannerExecutionResult(scanner_name="api", module_name="api", status="completed", checks_applicable=10, checks_passed=10, checks_failed=0),
        ScannerExecutionResult(scanner_name="db", module_name="database", status="completed", checks_applicable=10, checks_passed=10, checks_failed=0),
        ScannerExecutionResult(scanner_name="sca", module_name="dependencies", status="completed", checks_applicable=10, checks_passed=10, checks_failed=0),
        ScannerExecutionResult(scanner_name="sec", module_name="secrets", status="completed", checks_applicable=10, checks_passed=10, checks_failed=0),
        ScannerExecutionResult(scanner_name="infra", module_name="infrastructure", status="completed", checks_applicable=10, checks_passed=10, checks_failed=0),
        ScannerExecutionResult(scanner_name="cfg", module_name="configuration", status="completed", checks_applicable=10, checks_passed=10, checks_failed=0),
    ]
    findings = [{"id": "v1", "category": "source_code", "severity": "critical", "status": "open", "confidence": "high"}]
    score = compute_security_score(job_results=jobs, findings=findings)
    assert score.scan_coverage == 100.0
    assert score.release_gate_status == "fail"
    assert any("critical" in r.lower() for r in score.release_gate_reasons)


def test_technology_detector_finds_expected_stacks():
    res = detect_technologies(FIXTURE_DIR)
    detected = set(res["detected"])
    assert "Python" in detected
    assert "Next.js" in detected
    assert "Supabase" in detected
    assert "REST API" in detected
    assert "Docker-based application" in detected
