"""Normalized finding, job outcome, and scoring models."""

from __future__ import annotations

import hashlib
from typing import Literal
from pydantic import BaseModel, Field


Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["high", "medium", "low"]
JobStatus = Literal["queued", "running", "completed", "failed", "skipped", "unsupported", "partial", "cancelled"]
ScoreCategory = Literal[
    "source_code",
    "auth_authz",
    "api",
    "database",
    "dependency",
    "secret",
    "infrastructure",
    "configuration",
]


class AffectedLocation(BaseModel):
    file_path: str
    start_line: int | None = None
    end_line: int | None = None
    symbol_name: str | None = None
    snippet_redacted: str | None = None


class NormalizedFinding(BaseModel):
    title: str
    description: str
    category: ScoreCategory
    module: str
    scanner_name: str
    rule_id: str
    severity: Severity
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cwe_id: str | None = None
    cve_id: str | None = None
    owasp_category: str | None = None
    confidence: Confidence = "medium"
    remediation_summary: str
    business_impact: str = ""
    locations: list[AffectedLocation] = Field(default_factory=list)
    evidence_redacted: str = ""
    evidence_type: str = "code_snippet"
    proposed_fix_original: str | None = None
    proposed_fix_replacement: str | None = None

    def compute_fingerprint(self) -> str:
        loc_key = ""
        if self.locations:
            first = self.locations[0]
            loc_key = f"{first.file_path}:{first.start_line or 0}"
        raw = f"{self.category}|{self.rule_id}|{self.title}|{loc_key}|{self.cve_id or ''}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


class ScannerExecutionResult(BaseModel):
    scanner_name: str
    module_name: str
    status: JobStatus
    scanner_version: str | None = None
    db_version: str | None = None
    duration_ms: int = 0
    checks_applicable: int = 0
    checks_passed: int = 0
    checks_failed: int = 0
    checks_untested: int = 0
    checks_unsupported: int = 0
    findings: list[NormalizedFinding] = Field(default_factory=list)
    raw_output_redacted: str = ""
    error_message: str | None = None


class CategoryScoreBreakdown(BaseModel):
    category: ScoreCategory
    label: str
    weight_percent: float
    applicable_checks: int
    passed_checks: int
    failed_checks: int
    untested_checks: int
    unsupported_checks: int
    coverage_percent: float
    category_score: float | None
    weighted_contribution: float | None
    findings_by_severity: dict[str, int]


class SecurityAssessmentScore(BaseModel):
    assessment_score: float | None
    scan_coverage: float
    evidence_confidence: float
    remediation_progress: float
    is_provisional: bool
    release_gate_status: Literal["pass", "fail", "blocked_insufficient_evidence"]
    release_gate_reasons: list[str]
    category_breakdown: list[CategoryScoreBreakdown]
    disclaimer: str = (
        "An automated security score reflects only the checks executed in this scan. "
        "It is NOT a guarantee of security. Untested, unsupported, and manual business-logic controls must be reviewed."
    )
