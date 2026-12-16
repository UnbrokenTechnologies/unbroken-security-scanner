"""Transparent, documented Security Scoring Engine."""

from __future__ import annotations

from backend.scanner_engine.models import (
    CategoryScoreBreakdown,
    NormalizedFinding,
    ScannerExecutionResult,
    ScoreCategory,
    SecurityAssessmentScore,
)


CATEGORY_WEIGHTS: dict[ScoreCategory, tuple[str, float]] = {
    "source_code": ("Source Code Security", 20.0),
    "auth_authz": ("Authentication and Authorization", 20.0),
    "api": ("API Security", 15.0),
    "database": ("Database Security", 15.0),
    "dependency": ("Dependency Security", 10.0),
    "secret": ("Secret Management", 10.0),
    "infrastructure": ("Infrastructure Security", 5.0),
    "configuration": ("Configuration Security", 5.0),
}

SEVERITY_PENALTIES: dict[str, float] = {
    "critical": 25.0,
    "high": 15.0,
    "medium": 7.0,
    "low": 2.5,
    "info": 0.0,
}

CONFIDENCE_WEIGHTS: dict[str, float] = {
    "high": 1.0,
    "medium": 0.75,
    "low": 0.5,
}


def compute_security_score(
    job_results: list[ScannerExecutionResult],
    findings: list[dict],
    min_coverage_for_gate: float = 50.0,
    accepted_risk_vuln_ids: set[str] | None = None,
) -> SecurityAssessmentScore:
    """
    Calculate transparent assessment score, coverage, evidence confidence, remediation progress,
    and production release gate status.

    Rules:
    - Skipped, untested, or unsupported checks are NEVER counted as passed.
    - Untested projects receive assessment_score=None (insufficient evidence) and provisional=True.
    - Unresolved findings penalize their category proportionally by severity and confidence.
    """
    accepted_risk_vuln_ids = accepted_risk_vuln_ids or set()
    category_stats: dict[ScoreCategory, dict] = {
        cat: {
            "applicable": 0,
            "passed": 0,
            "failed": 0,
            "untested": 0,
            "unsupported": 0,
            "sev": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "penalty": 0.0,
            "confidence_sum": 0.0,
            "finding_count": 0,
        }
        for cat in CATEGORY_WEIGHTS
    }

    # Aggregate job check metrics mapped into categories
    module_to_cat: dict[str, ScoreCategory] = {
        "source_code": "source_code",
        "sast": "source_code",
        "mobile": "source_code",
        "windows": "source_code",
        "auth": "auth_authz",
        "auth_authz": "auth_authz",
        "erp": "auth_authz",
        "api": "api",
        "web_passive": "api",
        "database": "database",
        "supabase": "database",
        "dependencies": "dependency",
        "dependency": "dependency",
        "sca": "dependency",
        "secrets": "secret",
        "secret": "secret",
        "infrastructure": "infrastructure",
        "configuration": "configuration",
        "payment": "api",
    }

    for job in job_results:
        cat = module_to_cat.get(job.module_name, "configuration")
        st = category_stats[cat]
        st["applicable"] += max(0, job.checks_applicable)
        st["passed"] += max(0, job.checks_passed)
        st["failed"] += max(0, job.checks_failed)
        st["untested"] += max(0, job.checks_untested)
        st["unsupported"] += max(0, job.checks_unsupported)

    unresolved_critical = 0
    unresolved_high = 0
    exposed_privileged_secrets = 0
    resolved_or_closed = 0
    total_actionable = 0
    unaccepted_residual_risks = 0

    for f in findings:
        cat = f.get("category", "configuration")
        if cat not in category_stats:
            cat = "configuration"
        sev = f.get("severity", "info")
        status = f.get("status", "open")
        conf = f.get("confidence", "medium")
        vuln_id = f.get("id", "")

        if sev in category_stats[cat]["sev"]:
            category_stats[cat]["sev"][sev] += 1

        if sev in ("critical", "high", "medium", "low"):
            total_actionable += 1
            if status in ("resolved", "false_positive"):
                resolved_or_closed += 1

        # Active/unresolved findings affect score and release gate
        if status in ("open", "in_progress", "fixed_pending_verification"):
            penalty = SEVERITY_PENALTIES.get(sev, 0.0) * CONFIDENCE_WEIGHTS.get(conf, 0.75)
            category_stats[cat]["penalty"] += penalty
            category_stats[cat]["confidence_sum"] += CONFIDENCE_WEIGHTS.get(conf, 0.75)
            category_stats[cat]["finding_count"] += 1

            if sev == "critical":
                unresolved_critical += 1
            elif sev == "high":
                unresolved_high += 1
            if cat == "secret" and sev in ("critical", "high"):
                exposed_privileged_secrets += 1
        elif status == "accepted_risk" and vuln_id not in accepted_risk_vuln_ids:
            unaccepted_residual_risks += 1

    breakdowns: list[CategoryScoreBreakdown] = []
    total_executed_checks = 0
    total_applicable_checks = 0
    weighted_score_sum = 0.0
    evaluated_weight_sum = 0.0

    for cat, (label, weight) in CATEGORY_WEIGHTS.items():
        st = category_stats[cat]
        executed = st["passed"] + st["failed"]
        applicable = max(st["applicable"], executed + st["untested"])
        total_executed_checks += executed
        total_applicable_checks += applicable

        if applicable == 0:
            cov = 0.0
        else:
            cov = round((executed / applicable) * 100.0, 2)

        if executed == 0:
            cat_score = None
            weighted_contrib = None
        else:
            # Base score combines check pass ratio and finding severity penalties
            pass_ratio_score = (st["passed"] / executed) * 100.0 if executed > 0 else 0.0
            cat_score = round(max(0.0, min(100.0, pass_ratio_score - st["penalty"] * 0.65)), 2)
            weighted_contrib = round(cat_score * (weight / 100.0), 2)
            weighted_score_sum += weighted_contrib
            evaluated_weight_sum += weight

        breakdowns.append(
            CategoryScoreBreakdown(
                category=cat,
                label=label,
                weight_percent=weight,
                applicable_checks=applicable,
                passed_checks=st["passed"],
                failed_checks=st["failed"],
                untested_checks=st["untested"],
                unsupported_checks=st["unsupported"],
                coverage_percent=cov,
                category_score=cat_score,
                weighted_contribution=weighted_contrib,
                findings_by_severity=st["sev"],
            )
        )

    scan_coverage = round((total_executed_checks / total_applicable_checks) * 100.0, 2) if total_applicable_checks > 0 else 0.0

    if evaluated_weight_sum == 0.0 or total_executed_checks == 0:
        assessment_score = None
        is_provisional = True
    else:
        # Normalize over evaluated weights when partial, and flag provisional if coverage < 60%
        assessment_score = round((weighted_score_sum / evaluated_weight_sum) * 100.0, 2)
        is_provisional = scan_coverage < 60.0

    # Evidence confidence depends on scan coverage and job success ratio
    successful_jobs = sum(1 for j in job_results if j.status == "completed")
    job_ratio = (successful_jobs / len(job_results)) if job_results else 0.0
    evidence_confidence = round(min(100.0, (scan_coverage * 0.65) + (job_ratio * 35.0)), 2)

    remediation_progress = round((resolved_or_closed / total_actionable) * 100.0, 2) if total_actionable > 0 else (100.0 if total_executed_checks > 0 else 0.0)

    # Default Production Release Gate
    reasons: list[str] = []
    if total_executed_checks == 0 or scan_coverage < min_coverage_for_gate:
        reasons.append(f"Insufficient scan coverage ({scan_coverage}% < required {min_coverage_for_gate}%).")
    if unresolved_critical > 0:
        reasons.append(f"{unresolved_critical} unresolved critical vulnerability(ies).")
    if unresolved_high > 0:
        reasons.append(f"{unresolved_high} unresolved high vulnerability(ies).")
    if exposed_privileged_secrets > 0:
        reasons.append(f"{exposed_privileged_secrets} confirmed high/critical exposed secret(s).")

    auth_cat = next((b for b in breakdowns if b.category == "auth_authz"), None)
    if auth_cat and auth_cat.applicable_checks > 0:
        if auth_cat.failed_checks > 0:
            reasons.append(f"Authentication/Authorization checks failed ({auth_cat.failed_checks} failed).")
        elif auth_cat.passed_checks == 0:
            reasons.append("Required Authentication/Authorization checks have not been verified.")

    if unaccepted_residual_risks > 0:
        reasons.append(f"{unaccepted_residual_risks} residual risk(s) require manual approval record.")

    if total_executed_checks == 0 or scan_coverage < min_coverage_for_gate:
        gate_status = "blocked_insufficient_evidence"
    elif reasons:
        gate_status = "fail"
    else:
        gate_status = "pass"

    return SecurityAssessmentScore(
        assessment_score=assessment_score,
        scan_coverage=scan_coverage,
        evidence_confidence=evidence_confidence,
        remediation_progress=remediation_progress,
        is_provisional=is_provisional,
        release_gate_status=gate_status,
        release_gate_reasons=reasons,
        category_breakdown=breakdowns,
    )
