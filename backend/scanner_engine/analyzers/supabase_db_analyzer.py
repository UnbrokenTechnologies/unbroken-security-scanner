"""Supabase & Database Security Audit Module."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

from backend.scanner_engine.detector import DEFAULT_EXCLUDED_DIRS
from backend.scanner_engine.models import AffectedLocation, NormalizedFinding, ScannerExecutionResult


DEFAULT_PERMISSION_ROLES = [
    "Anonymous",
    "Customer",
    "Authenticated User",
    "Employee",
    "Store Manager",
    "Warehouse Manager",
    "Accountant",
    "Administrator",
    "Super Administrator",
]


def run_supabase_database_audit(target_path: Path, exclusions: list[str] | None = None) -> dict[str, Any]:
    """
    Analyze SQL migrations, supabase/config.toml, Edge Functions, and optional Supabase Security Advisor JSON exports.
    Generates SQL/RLS remediation suggestions WITHOUT automatically executing database changes.
    """
    t0 = time.monotonic()
    excl = set(DEFAULT_EXCLUDED_DIRS) | set(exclusions or [])
    findings: list[NormalizedFinding] = []
    checks_passed = 0
    checks_failed = 0

    sql_files: list[Path] = []
    config_tomls: list[Path] = []
    edge_functions: list[Path] = []

    for root, dirs, files in os.walk(target_path, followlinks=False):
        dirs[:] = [d for d in dirs if d not in excl]
        for fname in files:
            fp = Path(root) / fname
            low = fname.lower()
            if low.endswith(".sql"):
                sql_files.append(fp)
            elif low == "config.toml" and "supabase" in str(fp).lower():
                config_tomls.append(fp)
            elif "supabase" in str(fp).lower() and "functions" in str(fp).lower() and low in ("index.ts", "index.js"):
                edge_functions.append(fp)

    if not (sql_files or config_tomls or edge_functions):
        return {
            "result": ScannerExecutionResult(
                scanner_name="builtin-supabase",
                module_name="supabase",
                status="skipped",
                scanner_version="1.0.0",
                error_message="No SQL migration files, Supabase config.toml, or Edge Functions found.",
            ),
            "tables": [],
            "permission_matrix": [],
        }

    created_tables: dict[str, str] = {}
    rls_enabled_tables: set[str] = set()
    table_policies: dict[str, list[str]] = {}

    for sf in sql_files:
        rel = str(sf.relative_to(target_path))
        txt = sf.read_text(encoding="utf-8", errors="ignore")

        # Track CREATE TABLE
        for m in re.finditer(r"(?i)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_.\"`]+)", txt):
            tbl = m.group(1).replace('"', "").replace("public.", "").lower()
            created_tables[tbl] = rel

        # Track ENABLE ROW LEVEL SECURITY
        for m in re.finditer(r"(?i)ALTER\s+TABLE\s+([a-zA-Z0-9_.\"`]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", txt):
            tbl = m.group(1).replace('"', "").replace("public.", "").lower()
            rls_enabled_tables.add(tbl)

        # Check unsafe permissive RLS policies: USING (true) or WITH CHECK (true)
        for m in re.finditer(
            r"(?is)CREATE\s+POLICY\s+([\"a-zA-Z0-9_\s]+?)\s+ON\s+([a-zA-Z0-9_.\"`]+)(.*?);",
            txt,
        ):
            pol_name = m.group(1).strip().strip('"')
            tbl = m.group(2).replace('"', "").replace("public.", "").lower()
            body = m.group(3)
            table_policies.setdefault(tbl, []).append(pol_name)

            is_select_only = bool(re.search(r"(?i)\bFOR\s+SELECT\b", body))
            targets_anon_or_public = bool(re.search(r"(?i)\bTO\s+(?:public|anon)\b", body)) or not re.search(r"(?i)\bTO\s+", body)
            if re.search(r"(?i)(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)", body):
                if not is_select_only or targets_anon_or_public:
                    checks_failed += 1
                    sev = "critical" if not is_select_only else "high"
                    findings.append(
                        NormalizedFinding(
                            title=f"Unsafe Permissive RLS Policy '{pol_name}' on Table '{tbl}'",
                            description=(
                                f"RLS policy '{pol_name}' in {rel} uses an unrestricted `(true)` predicate "
                                f"{'for public/anon roles' if targets_anon_or_public else 'for mutating operations'}."
                            ),
                            category="database",
                            module="supabase",
                            scanner_name="builtin-supabase",
                            rule_id="SUPA-RLS-TRUE",
                            severity=sev,  # type: ignore[arg-type]
                            cvss_score=9.1 if sev == "critical" else 7.5,
                            cwe_id="CWE-284",
                            owasp_category="A01:2021",
                            confidence="high",
                            remediation_summary=(
                                f"Restrict policy '{pol_name}' to authenticated ownership/tenant checks such as "
                                f"`USING (auth.uid() = user_id)` and specify explicit `TO authenticated`."
                            ),
                            locations=[AffectedLocation(file_path=rel, snippet_redacted=m.group(0)[:240])],
                            evidence_redacted=m.group(0)[:240],
                            evidence_type="sql_statement",
                            proposed_fix_original=m.group(0)[:180],
                            proposed_fix_replacement=(
                                f"-- Backup & review before applying:\n"
                                f"DROP POLICY IF EXISTS \"{pol_name}\" ON public.{tbl};\n"
                                f"CREATE POLICY \"{pol_name}\" ON public.{tbl} FOR ALL TO authenticated "
                                f"USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);"
                            ),
                        )
                    )
                else:
                    checks_passed += 1

        # Check SECURITY DEFINER without search_path
        for m in re.finditer(r"(?is)CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([a-zA-Z0-9_.\"`\(,\s\)]+).*?SECURITY\s+DEFINER(.*?)(?:\$\$|AS\s+')", txt):
            fn_sig = m.group(1).strip()
            fn_hdr = m.group(2)
            if "search_path" not in fn_hdr.lower():
                checks_failed += 1
                findings.append(
                    NormalizedFinding(
                        title=f"SECURITY DEFINER Function Missing Explicit search_path: {fn_sig[:60]}",
                        description="PostgreSQL SECURITY DEFINER functions without `SET search_path` are vulnerable to search_path hijacking and privilege escalation.",
                        category="database",
                        module="supabase",
                        scanner_name="builtin-supabase",
                        rule_id="SUPA-SECDEF-SEARCHPATH",
                        severity="high",
                        cvss_score=8.1,
                        cwe_id="CWE-426",
                        owasp_category="A01:2021",
                        confidence="high",
                        remediation_summary="Add `SET search_path = public, pg_temp` (or `SET search_path = ''`) to the function definition.",
                        locations=[AffectedLocation(file_path=rel, snippet_redacted=m.group(0)[:220])],
                        evidence_redacted=m.group(0)[:220],
                        evidence_type="sql_statement",
                    )
                )
            else:
                checks_passed += 1

        # Check public storage buckets
        if re.search(r"(?is)storage\.buckets.*?true", txt):
            checks_failed += 1
            findings.append(
                NormalizedFinding(
                    title="Public Supabase Storage Bucket Declared in Migration",
                    description=f"Migration {rel} appears to configure a public storage bucket. Verify whether sensitive user/invoice files are stored here.",
                    category="database",
                    module="supabase",
                    scanner_name="builtin-supabase",
                    rule_id="SUPA-PUBLIC-BUCKET",
                    severity="medium",
                    cwe_id="CWE-200",
                    owasp_category="A01:2021",
                    confidence="medium",
                    remediation_summary="Set `public = false` for private buckets and use signed URLs + storage.objects RLS policies.",
                    locations=[AffectedLocation(file_path=rel)],
                    evidence_type="sql_statement",
                )
            )

        # Check GRANT ALL TO anon / public
        if re.search(r"(?i)GRANT\s+ALL\b.*?\bTO\s+(?:anon|public)\b", txt):
            checks_failed += 1
            findings.append(
                NormalizedFinding(
                    title="Excessive Database Privileges Granted to anon/public Role",
                    description=f"Migration {rel} grants ALL privileges to anon or public.",
                    category="database",
                    module="supabase",
                    scanner_name="builtin-supabase",
                    rule_id="SUPA-GRANT-ANON",
                    severity="critical",
                    cvss_score=9.0,
                    cwe_id="CWE-269",
                    owasp_category="A01:2021",
                    confidence="high",
                    remediation_summary="Revoke excessive grants from `anon` and enforce granular least-privilege grants + RLS.",
                    locations=[AffectedLocation(file_path=rel)],
                    evidence_type="sql_statement",
                )
            )

    # Tables without RLS enabled
    table_summary = []
    for tbl, src_file in created_tables.items():
        has_rls = tbl in rls_enabled_tables
        pols = table_policies.get(tbl, [])
        table_summary.append({"table": tbl, "file": src_file, "rls_enabled": has_rls, "policies": pols})
        if not has_rls:
            checks_failed += 1
            findings.append(
                NormalizedFinding(
                    title=f"Table '{tbl}' Does Not Enable Row Level Security (RLS)",
                    description=f"Table '{tbl}' created in {src_file} has no `ENABLE ROW LEVEL SECURITY` statement in scanned migrations.",
                    category="database",
                    module="supabase",
                    scanner_name="builtin-supabase",
                    rule_id="SUPA-NO-RLS",
                    severity="critical",
                    cvss_score=9.1,
                    cwe_id="CWE-284",
                    owasp_category="A01:2021",
                    confidence="high",
                    remediation_summary=(
                        f"Enable RLS and define explicit least-privilege policies:\n"
                        f"ALTER TABLE public.{tbl} ENABLE ROW LEVEL SECURITY;"
                    ),
                    locations=[AffectedLocation(file_path=src_file)],
                    evidence_redacted=f"CREATE TABLE {tbl} without ENABLE ROW LEVEL SECURITY",
                    evidence_type="sql_statement",
                )
            )
        else:
            checks_passed += 1

    # Check supabase/config.toml Edge Function verify_jwt
    for cf in config_tomls:
        rel = str(cf.relative_to(target_path))
        txt = cf.read_text(encoding="utf-8", errors="ignore")
        if re.search(r"(?i)verify_jwt\s*=\s*false", txt):
            checks_failed += 1
            findings.append(
                NormalizedFinding(
                    title="Supabase Edge Function Configured with verify_jwt = false",
                    description=f"{rel} disables automatic JWT verification for one or more Edge Functions.",
                    category="auth_authz",
                    module="supabase",
                    scanner_name="builtin-supabase",
                    rule_id="SUPA-EDGE-NO-JWT",
                    severity="high",
                    cvss_score=7.5,
                    cwe_id="CWE-306",
                    owasp_category="A07:2021",
                    confidence="high",
                    remediation_summary="Enable `verify_jwt = true` unless the function is a webhook using cryptographic HMAC verification.",
                    locations=[AffectedLocation(file_path=rel)],
                )
            )

    # Default role permission matrix template derived from discovered tables
    permission_matrix = [
        {
            "role": role,
            "tables": [
                {
                    "table": t["table"],
                    "rls_enabled": t["rls_enabled"],
                    "expected_access": (
                        "None / Public Catalog Only"
                        if role == "Anonymous"
                        else ("Own Records Only" if role in ("Customer", "Authenticated User") else "Scoped Role Policy")
                    ),
                    "status": "failed" if not t["rls_enabled"] else "requires_manual_review",
                }
                for t in table_summary
            ],
        }
        for role in DEFAULT_PERMISSION_ROLES
    ]

    return {
        "result": ScannerExecutionResult(
            scanner_name="builtin-supabase",
            module_name="supabase",
            status="completed",
            scanner_version="1.0.0",
            duration_ms=int((time.monotonic() - t0) * 1000),
            checks_applicable=max(1, checks_passed + checks_failed),
            checks_passed=checks_passed,
            checks_failed=checks_failed,
            findings=findings,
        ),
        "tables": table_summary,
        "permission_matrix": permission_matrix,
    }


def parse_supabase_advisor_import(raw_json: list[dict[str, Any]] | dict[str, Any]) -> list[NormalizedFinding]:
    """Normalize manually imported Supabase Security Advisor findings."""
    items = raw_json if isinstance(raw_json, list) else raw_json.get("lints", raw_json.get("findings", []))
    findings: list[NormalizedFinding] = []
    level_map = {"ERROR": "high", "WARN": "medium", "INFO": "info", "CRITICAL": "critical"}
    for it in items:
        sev = level_map.get(str(it.get("level", it.get("severity", "WARN"))).upper(), "medium")
        findings.append(
            NormalizedFinding(
                title=f"[Supabase Advisor] {it.get('title', it.get('name', 'Advisor Lint'))}",
                description=str(it.get("detail") or it.get("description") or ""),
                category="database",
                module="supabase",
                scanner_name="supabase-advisor-import",
                rule_id=str(it.get("name", "SUPA-ADVISOR")),
                severity=sev,  # type: ignore[arg-type]
                owasp_category="A05:2021",
                confidence="high",
                remediation_summary=str(it.get("remediation") or "Apply recommended Supabase Security Advisor fix after review."),
                locations=[AffectedLocation(file_path=str(it.get("metadata", {}).get("entity", "supabase-database")))],
            )
        )
    return findings
