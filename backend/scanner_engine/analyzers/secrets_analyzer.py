"""Built-in deterministic Secret & High-Entropy Credential Scanner."""

from __future__ import annotations

import math
import os
import re
import time
from pathlib import Path
from typing import Any

from backend.scanner_engine.detector import DEFAULT_EXCLUDED_DIRS
from backend.scanner_engine.models import AffectedLocation, NormalizedFinding, ScannerExecutionResult
from backend.security.redaction import redact_secrets


SECRET_RULES: list[dict[str, Any]] = [
    {
        "id": "SEC-AWS-KEY",
        "title": "Hardcoded AWS Access Key ID",
        "pattern": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
        "severity": "critical",
        "cvss": 9.1,
        "cwe": "CWE-798",
        "remediation": "Revoke the AWS access key in IAM immediately and use IAM roles or environment credentials.",
    },
    {
        "id": "SEC-GITHUB-PAT",
        "title": "Exposed GitHub Personal Access Token",
        "pattern": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,255}\b|\bgithub_pat_[A-Za-z0-9_]{22,255}\b"),
        "severity": "critical",
        "cvss": 9.1,
        "cwe": "CWE-798",
        "remediation": "Revoke the GitHub token immediately and store CI/CD tokens in encrypted secrets.",
    },
    {
        "id": "SEC-STRIPE-LIVE",
        "title": "Exposed Stripe Live Secret/Restricted Key",
        "pattern": re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,128}\b"),
        "severity": "critical",
        "cvss": 9.8,
        "cwe": "CWE-798",
        "remediation": "Roll the Stripe live API key in the Stripe Dashboard immediately and keep it strictly server-side.",
    },
    {
        "id": "SEC-PRIVATE-KEY",
        "title": "Committed Private Cryptographic Key",
        "pattern": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
        "severity": "critical",
        "cvss": 9.0,
        "cwe": "CWE-321",
        "remediation": "Remove private keys from source control, rotate keypairs, and use an OS/KMS vault.",
    },
    {
        "id": "SEC-SUPABASE-SERVICE-ROLE",
        "title": "Exposed Supabase service_role Key or Privileged Client Exposure",
        "pattern": re.compile(r"(?i)(?:SUPABASE_SERVICE_ROLE_KEY|service_role)\s*[:=]\s*['\"]?(eyJ[A-Za-z0-9_\-]{15,}\.[A-Za-z0-9_\-]{15,}\.[A-Za-z0-9_\-]{10,})"),
        "severity": "critical",
        "cvss": 9.6,
        "cwe": "CWE-798",
        "remediation": "Never expose Supabase service_role keys in source code, .env commits, or client bundles; rotate the key in Supabase settings.",
    },
    {
        "id": "SEC-AI-API-KEY",
        "title": "Hardcoded AI Provider API Key (OpenAI/Anthropic/Google)",
        "pattern": re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9\-_]{24,160}\b|\bAIza[0-9A-Za-z\-_]{35}\b"),
        "severity": "high",
        "cvss": 7.5,
        "cwe": "CWE-798",
        "remediation": "Revoke the exposed API key and inject it via runtime environment variables.",
    },
    {
        "id": "SEC-DB-URI-CREDS",
        "title": "Database Connection String with Embedded Password",
        "pattern": re.compile(r"(?:postgres|postgresql|mysql|mongodb|redis)(?:\+\w+)?://[^:\s/'\"]+:[^@\s'\"]{4,}@[^\s'\"]+"),
        "severity": "high",
        "cvss": 8.2,
        "cwe": "CWE-256",
        "remediation": "Remove hardcoded database passwords from code/configs; load credentials from encrypted secrets or environment.",
    },
    {
        "id": "SEC-HARDCODED-SECRET-ASSIGN",
        "title": "Hardcoded Password, JWT Secret, or API Key Assignment",
        "pattern": re.compile(
            r"(?i)\b(?:jwt_secret|secret_key|api_secret|client_secret|db_password|admin_password|webhook_secret|encryption_key)\b\s*[:=]\s*['\"]([^'\"]{8,})['\"]"
        ),
        "severity": "high",
        "cvss": 7.5,
        "cwe": "CWE-798",
        "remediation": "Replace hardcoded secrets with environment variable lookups and secret validation at startup.",
    },
]

TEXT_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json", ".yaml", ".yml",
    ".toml", ".env", ".ini", ".cfg", ".conf", ".php", ".java", ".cs", ".dart",
    ".sql", ".sh", ".ps1", ".rb", ".go", ".rs", ".xml", ".properties", ".tf",
}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {ch: s.count(ch) / len(s) for ch in set(s)}
    return -sum(p * math.log2(p) for p in freq.values())


def run_builtin_secrets_scan(target_path: Path, exclusions: list[str] | None = None) -> ScannerExecutionResult:
    t0 = time.monotonic()
    excl = set(DEFAULT_EXCLUDED_DIRS) | set(exclusions or [])
    findings: list[NormalizedFinding] = []
    scanned_files = 0
    seen_fingerprints: set[str] = set()

    for root, dirs, files in os.walk(target_path, followlinks=False):
        dirs[:] = [d for d in dirs if d not in excl]
        for fname in files:
            fp = Path(root) / fname
            if fp.is_symlink():
                continue
            lower_name = fname.lower()
            is_env_file = lower_name.startswith(".env") and not lower_name.endswith(".example")
            if fp.suffix.lower() not in TEXT_EXTENSIONS and not is_env_file:
                continue
            if fp.stat().st_size > 2 * 1024 * 1024:
                continue

            scanned_files += 1
            rel_path = str(fp.relative_to(target_path))
            content = fp.read_text(encoding="utf-8", errors="ignore")

            if is_env_file and content.strip():
                f_env = NormalizedFinding(
                    title="Environment File (.env) Present in Project Source",
                    description=f"The file '{rel_path}' appears to contain environment configuration and potential secrets.",
                    category="secret",
                    module="secrets",
                    scanner_name="builtin-secrets",
                    rule_id="SEC-ENV-FILE",
                    severity="medium",
                    cvss_score=5.5,
                    cwe_id="CWE-312",
                    owasp_category="A05:2021",
                    confidence="high",
                    remediation_summary="Ensure .env files are listed in .gitignore and never committed or packaged with builds.",
                    locations=[AffectedLocation(file_path=rel_path, start_line=1)],
                    evidence_redacted="[Redacted .env contents]",
                    evidence_type="config_file",
                )
                fp_hash = f_env.compute_fingerprint()
                if fp_hash not in seen_fingerprints:
                    seen_fingerprints.add(fp_hash)
                    findings.append(f_env)

            lines = content.splitlines()
            for idx, line in enumerate(lines, start=1):
                if len(line) > 2000:
                    continue
                for rule in SECRET_RULES:
                    m = rule["pattern"].search(line)
                    if not m:
                        continue
                    # Ignore obvious placeholders
                    matched_lower = m.group(0).lower()
                    if any(ph in matched_lower for ph in ("example", "changeme", "your_", "placeholder", "dummy", "<secret>", "test_only_placeholder")):
                        continue
                    # Additional check for generic assignments: ensure non-trivial entropy or explicit secret keyword
                    if rule["id"] == "SEC-HARDCODED-SECRET-ASSIGN" and m.groups():
                        val = m.group(1)
                        if shannon_entropy(val) < 2.6 and len(val) < 12:
                            continue

                    # Check client-side exposure in NEXT_PUBLIC_ / VITE_ / REACT_APP_
                    sev = rule["severity"]
                    if any(prefix in line for prefix in ("NEXT_PUBLIC_", "VITE_", "REACT_APP_")) and "service_role" in matched_lower:
                        sev = "critical"

                    redacted_line = redact_secrets(line.strip()[:300])
                    finding = NormalizedFinding(
                        title=rule["title"],
                        description=f"Detected potential sensitive credential matching rule {rule['id']} in {rel_path} at line {idx}.",
                        category="secret",
                        module="secrets",
                        scanner_name="builtin-secrets",
                        rule_id=rule["id"],
                        severity=sev,
                        cvss_score=rule["cvss"],
                        cwe_id=rule["cwe"],
                        owasp_category="A02:2021",
                        confidence="high",
                        remediation_summary=rule["remediation"],
                        business_impact="Exposed credentials can allow unauthorized access to cloud infrastructure, databases, or payment APIs.",
                        locations=[
                            AffectedLocation(
                                file_path=rel_path,
                                start_line=idx,
                                end_line=idx,
                                snippet_redacted=redacted_line,
                            )
                        ],
                        evidence_redacted=redacted_line,
                        evidence_type="code_snippet",
                    )
                    fp_hash = finding.compute_fingerprint()
                    if fp_hash not in seen_fingerprints:
                        seen_fingerprints.add(fp_hash)
                        findings.append(finding)

    duration_ms = int((time.monotonic() - t0) * 1000)
    return ScannerExecutionResult(
        scanner_name="builtin-secrets",
        module_name="secrets",
        status="completed",
        scanner_version="1.0.0",
        duration_ms=duration_ms,
        checks_applicable=max(1, scanned_files),
        checks_passed=max(0, scanned_files - len({loc.file_path for f in findings for loc in f.locations})),
        checks_failed=len(findings),
        findings=findings,
    )
