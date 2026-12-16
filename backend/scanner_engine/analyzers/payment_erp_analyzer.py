"""Payment System Security & Retail ERP Business Logic Security Analyzers."""

from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any

from backend.scanner_engine.detector import DEFAULT_EXCLUDED_DIRS
from backend.scanner_engine.models import AffectedLocation, NormalizedFinding, ScannerExecutionResult
from backend.security.redaction import redact_secrets


PAYMENT_CODE_RULES: list[dict[str, Any]] = [
    {
        "id": "PAY-WEBHOOK-NO-SIG",
        "pattern": re.compile(r"(?i)(?:webhook|ipn|payment[-_]callback).*(?:req\.body|request\.json|await\s+request\.body)"),
        "require_absence": re.compile(r"(?i)(?:constructEvent|verify|hmac|signature|stripe-signature|x-webhook-signature)"),
        "title": "Payment Webhook Handler May Lack Signature Verification",
        "description": "Webhook/callback endpoint reads request body without visible HMAC/provider signature verification in the same file.",
        "severity": "critical",
        "cwe": "CWE-345",
        "remediation": "Verify cryptographic webhook signatures (e.g., `stripe.webhooks.constructEvent` or HMAC-SHA256) before processing payment events.",
    },
    {
        "id": "PAY-CLIENT-AMOUNT",
        "pattern": re.compile(r"(?i)(?:req\.body|body|payload)\.(?:amount|total|price|discount)\b"),
        "title": "Potential Client-Controlled Payment Amount / Price / Discount",
        "description": "Code appears to read payment amount, total, price, or discount directly from client request payload.",
        "severity": "high",
        "cwe": "CWE-602",
        "remediation": "Recompute prices, discounts, taxes, and totals strictly on the server from authoritative database catalog records.",
    },
    {
        "id": "PAY-CARD-DATA-STORAGE",
        "pattern": re.compile(r"(?i)\b(?:card_number|cvv|cvc|pan_number|security_code)\b\s*[:=]"),
        "title": "Potential Storage or Logging of Raw Payment Card / CVV Data",
        "description": "Code references raw card number or CVV assignment. Storing CVV/raw PAN violates PCI DSS guidance.",
        "severity": "critical",
        "cwe": "CWE-312",
        "remediation": "Tokenize card data with your PCI-compliant payment processor; never store CVV/CVC or raw PAN.",
    },
]

ERP_CODE_RULES: list[dict[str, Any]] = [
    {
        "id": "ERP-DISCOUNT-REFUND-CHECK",
        "pattern": re.compile(r"(?i)(?:refund|stock[_-]?adjust|discount|cash[_-]?movement|day[_-]?clos|salary)"),
        "title": "Sensitive Retail ERP Business Flow Detected — Verify Server-Side RBAC & Audit Logging",
        "description": "Sensitive ERP workflow (refund, stock adjustment, discount, cash movement, day closing, or salary) requires strict role checks, approval workflows, and immutable audit logs.",
        "severity": "info",
        "cwe": "CWE-862",
        "remediation": "Verify server-side role authorization, store/warehouse tenant isolation, and immutable audit log entries.",
    },
]


PAYMENT_CHECKLIST_CONTROLS = [
    ("PAY-CHK-01", "Server-side payment amount and currency validation"),
    ("PAY-CHK-02", "Cryptographic webhook signature verification"),
    ("PAY-CHK-03", "Idempotency key enforcement to prevent duplicate charges"),
    ("PAY-CHK-04", "Refund and void authorization restricted to authorized roles"),
    ("PAY-CHK-05", "Wallet balance integrity protected with atomic DB transactions"),
    ("PAY-CHK-06", "No raw PAN/CVV stored in application DB or logs (PCI DSS 3.5 guidance)"),
]

ERP_CHECKLIST_CONTROLS = [
    ("ERP-CHK-01", "Multi-store data isolation enforced across queries and RLS"),
    ("ERP-CHK-02", "Multi-warehouse data isolation enforced"),
    ("ERP-CHK-03", "Stock adjustment and stock audit approval workflow"),
    ("ERP-CHK-04", "Discount, refund, and exchange authorization controls"),
    ("ERP-CHK-05", "Employee RBAC and salary data confidentiality"),
    ("ERP-CHK-06", "Cash movement authorization and day-closing integrity"),
    ("ERP-CHK-07", "Offline POS synchronization conflict & tampering validation"),
    ("ERP-CHK-08", "Immutable audit log integrity and backup/restore permissions"),
]


def run_payment_erp_scan(target_path: Path, exclusions: list[str] | None = None) -> dict[str, Any]:
    t0 = time.monotonic()
    excl = set(DEFAULT_EXCLUDED_DIRS) | set(exclusions or [])
    pay_findings: list[NormalizedFinding] = []
    erp_findings: list[NormalizedFinding] = []
    scanned = 0

    for root, dirs, files in os.walk(target_path, followlinks=False):
        dirs[:] = [d for d in dirs if d not in excl]
        for fname in files:
            fp = Path(root) / fname
            if fp.suffix.lower() not in (".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".java", ".cs", ".dart"):
                continue
            scanned += 1
            rel = str(fp.relative_to(target_path))
            txt = fp.read_text(encoding="utf-8", errors="ignore")

            for rule in PAYMENT_CODE_RULES:
                m = rule["pattern"].search(txt)
                if m:
                    req_abs = rule.get("require_absence")
                    if req_abs and req_abs.search(txt):
                        continue
                    pay_findings.append(
                        NormalizedFinding(
                            title=rule["title"],
                            description=rule["description"],
                            category="api",
                            module="payment",
                            scanner_name="builtin-payment-erp",
                            rule_id=rule["id"],
                            severity=rule["severity"],
                            cwe_id=rule["cwe"],
                            owasp_category="API6:2023",
                            confidence="medium",
                            remediation_summary=rule["remediation"],
                            locations=[AffectedLocation(file_path=rel, snippet_redacted=redact_secrets(m.group(0)[:200]))],
                            evidence_redacted=redact_secrets(m.group(0)[:200]),
                        )
                    )

            for rule in ERP_CODE_RULES:
                m = rule["pattern"].search(txt)
                if m and len(erp_findings) < 25:
                    erp_findings.append(
                        NormalizedFinding(
                            title=rule["title"],
                            description=f"{rule['description']} (Matched '{m.group(0)}' in {rel})",
                            category="auth_authz",
                            module="erp",
                            scanner_name="builtin-payment-erp",
                            rule_id=rule["id"],
                            severity=rule["severity"],
                            cwe_id=rule["cwe"],
                            owasp_category="A01:2021",
                            confidence="low",
                            remediation_summary=rule["remediation"],
                            locations=[AffectedLocation(file_path=rel)],
                        )
                    )

    pay_res = ScannerExecutionResult(
        scanner_name="builtin-payment",
        module_name="payment",
        status="completed" if scanned > 0 else "skipped",
        scanner_version="1.0.0",
        duration_ms=int((time.monotonic() - t0) * 1000),
        checks_applicable=len(PAYMENT_CHECKLIST_CONTROLS),
        checks_passed=0,  # Business logic requires explicit verification; never fabricated
        checks_failed=len([f for f in pay_findings if f.severity in ("critical", "high", "medium")]),
        checks_untested=len(PAYMENT_CHECKLIST_CONTROLS),
        findings=pay_findings,
    )
    erp_res = ScannerExecutionResult(
        scanner_name="builtin-erp",
        module_name="erp",
        status="completed" if scanned > 0 else "skipped",
        scanner_version="1.0.0",
        duration_ms=int((time.monotonic() - t0) * 1000),
        checks_applicable=len(ERP_CHECKLIST_CONTROLS),
        checks_passed=0,
        checks_failed=0,
        checks_untested=len(ERP_CHECKLIST_CONTROLS),
        findings=erp_findings,
    )
    return {
        "payment_result": pay_res,
        "erp_result": erp_res,
        "payment_checklist": [{"control_id": cid, "title": t, "status": "requires_manual_review"} for cid, t in PAYMENT_CHECKLIST_CONTROLS],
        "erp_checklist": [{"control_id": cid, "title": t, "status": "requires_manual_review"} for cid, t in ERP_CHECKLIST_CONTROLS],
    }
