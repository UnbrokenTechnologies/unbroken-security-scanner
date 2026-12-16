"""Web Application Passive Security Analyzer & REST/GraphQL API Security Analyzer."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import yaml

from backend.scanner_engine.detector import DEFAULT_EXCLUDED_DIRS
from backend.scanner_engine.models import AffectedLocation, NormalizedFinding, ScannerExecutionResult
from backend.security.redaction import redact_secrets
from backend.security.validators import SecurityValidationError, validate_url_ssrf


REQUIRED_SECURITY_HEADERS = {
    "content-security-policy": ("Missing Content-Security-Policy (CSP) Header", "medium", "CWE-693", "Configure a strict Content-Security-Policy header."),
    "x-content-type-options": ("Missing X-Content-Type-Options Header", "low", "CWE-693", "Set `X-Content-Type-Options: nosniff`."),
    "x-frame-options": ("Missing X-Frame-Options / Clickjacking Protection", "medium", "CWE-1021", "Set `X-Frame-Options: DENY` or CSP `frame-ancestors`."),
    "referrer-policy": ("Missing Referrer-Policy Header", "low", "CWE-200", "Set `Referrer-Policy: strict-origin-when-cross-origin`."),
}


async def run_web_passive_scan(
    target_url: str,
    allow_private: bool = False,
    auth_headers: dict[str, str] | None = None,
) -> ScannerExecutionResult:
    """Strictly passive, non-destructive HTTP security header, cookie, TLS, and CORS inspection."""
    t0 = time.monotonic()
    try:
        clean_url = validate_url_ssrf(target_url, allow_private=allow_private, resolve_dns=True)
    except SecurityValidationError as exc:
        return ScannerExecutionResult(
            scanner_name="builtin-web-passive",
            module_name="web_passive",
            status="failed",
            checks_untested=1,
            error_message=str(exc),
        )

    findings: list[NormalizedFinding] = []
    checks_passed = 0
    checks_failed = 0
    parsed = urlparse(clean_url)

    if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        checks_failed += 1
        findings.append(
            NormalizedFinding(
                title="Target Uses Unencrypted HTTP Instead of HTTPS",
                description=f"Target URL '{clean_url}' communicates over plaintext HTTP.",
                category="configuration",
                module="web_passive",
                scanner_name="builtin-web-passive",
                rule_id="WEB-HTTPS-MISSING",
                severity="high",
                cvss_score=7.4,
                cwe_id="CWE-319",
                owasp_category="A02:2021",
                confidence="high",
                remediation_summary="Enforce HTTPS with TLS 1.2+ and redirect HTTP traffic to HTTPS.",
                locations=[AffectedLocation(file_path=clean_url)],
            )
        )
    else:
        checks_passed += 1

    try:
        async with httpx.AsyncClient(timeout=12.0, follow_redirects=False, verify=True) as client:
            headers = {"User-Agent": "UnbrokenSecurityScanner/1.0 (Passive Audit)"}
            if auth_headers:
                headers.update(auth_headers)
            resp = await client.get(clean_url, headers=headers)

            # Handle safe single-hop redirect validation
            if resp.is_redirect and resp.headers.get("location"):
                loc = resp.headers["location"]
                if loc.startswith("http://") or loc.startswith("https://"):
                    validate_url_ssrf(loc, allow_private=allow_private, resolve_dns=True)

            lower_headers = {k.lower(): v for k, v in resp.headers.items()}

            # 1. Security Headers
            for hdr, (title, sev, cwe, rem) in REQUIRED_SECURITY_HEADERS.items():
                if hdr not in lower_headers:
                    checks_failed += 1
                    findings.append(
                        NormalizedFinding(
                            title=title,
                            description=f"HTTP response from {clean_url} did not include the '{hdr}' security header.",
                            category="configuration",
                            module="web_passive",
                            scanner_name="builtin-web-passive",
                            rule_id=f"WEB-HDR-{hdr.upper()}",
                            severity=sev,  # type: ignore[arg-type]
                            cwe_id=cwe,
                            owasp_category="A05:2021",
                            confidence="high",
                            remediation_summary=rem,
                            locations=[AffectedLocation(file_path=clean_url)],
                            evidence_redacted=f"HTTP {resp.status_code} missing header: {hdr}",
                            evidence_type="http_exchange",
                        )
                    )
                else:
                    checks_passed += 1

            if parsed.scheme == "https" and "strict-transport-security" not in lower_headers:
                checks_failed += 1
                findings.append(
                    NormalizedFinding(
                        title="Missing Strict-Transport-Security (HSTS) Header",
                        description="HTTPS endpoint does not advertise HSTS.",
                        category="configuration",
                        module="web_passive",
                        scanner_name="builtin-web-passive",
                        rule_id="WEB-HDR-HSTS",
                        severity="medium",
                        cwe_id="CWE-319",
                        owasp_category="A05:2021",
                        confidence="high",
                        remediation_summary="Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
                        locations=[AffectedLocation(file_path=clean_url)],
                    )
                )
            else:
                checks_passed += 1

            # 2. Server fingerprinting
            if "server" in lower_headers or "x-powered-by" in lower_headers:
                checks_failed += 1
                disclosed = ", ".join(
                    f"{k}: {lower_headers[k]}" for k in ("server", "x-powered-by") if k in lower_headers
                )
                findings.append(
                    NormalizedFinding(
                        title="Server Technology Version Disclosure via HTTP Headers",
                        description=f"Response headers expose backend stack details: {disclosed}",
                        category="configuration",
                        module="web_passive",
                        scanner_name="builtin-web-passive",
                        rule_id="WEB-HDR-FINGERPRINT",
                        severity="info",
                        cwe_id="CWE-200",
                        owasp_category="A05:2021",
                        confidence="high",
                        remediation_summary="Suppress Server and X-Powered-By response headers.",
                        locations=[AffectedLocation(file_path=clean_url)],
                        evidence_redacted=disclosed,
                        evidence_type="http_exchange",
                    )
                )
            else:
                checks_passed += 1

            # 3. Cookie security attributes
            set_cookies = resp.headers.get_list("set-cookie")
            for ck in set_cookies:
                ck_low = ck.lower()
                missing_flags = []
                if "httponly" not in ck_low:
                    missing_flags.append("HttpOnly")
                if parsed.scheme == "https" and "secure" not in ck_low:
                    missing_flags.append("Secure")
                if "samesite" not in ck_low:
                    missing_flags.append("SameSite")
                if missing_flags:
                    checks_failed += 1
                    findings.append(
                        NormalizedFinding(
                            title=f"Insecure Cookie Flags (Missing {', '.join(missing_flags)})",
                            description="Session or application cookie is missing recommended security attributes.",
                            category="auth_authz",
                            module="web_passive",
                            scanner_name="builtin-web-passive",
                            rule_id="WEB-COOKIE-FLAGS",
                            severity="medium",
                            cwe_id="CWE-614",
                            owasp_category="A07:2021",
                            confidence="high",
                            remediation_summary="Set `HttpOnly`, `Secure`, and `SameSite=Lax` (or `Strict`) on sensitive cookies.",
                            locations=[AffectedLocation(file_path=clean_url)],
                            evidence_redacted=redact_secrets(ck.split(";")[0] + "; [attributes inspected]"),
                            evidence_type="http_exchange",
                        )
                    )
                else:
                    checks_passed += 1

            # 4. Passive CORS reflection test
            cors_resp = await client.get(clean_url, headers={"Origin": "https://untrusted.example.invalid"})
            acao = cors_resp.headers.get("access-control-allow-origin", "")
            acac = cors_resp.headers.get("access-control-allow-credentials", "").lower()
            if acao == "https://untrusted.example.invalid" or (acao == "*" and acac == "true"):
                checks_failed += 1
                findings.append(
                    NormalizedFinding(
                        title="CORS Origin Reflection / Credentialed Wildcard Misconfiguration",
                        description=f"Endpoint returned Access-Control-Allow-Origin: {acao} (credentials={acac}) for an untrusted Origin.",
                        category="api",
                        module="web_passive",
                        scanner_name="builtin-web-passive",
                        rule_id="WEB-CORS-REFLECT",
                        severity="high",
                        cvss_score=7.5,
                        cwe_id="CWE-942",
                        owasp_category="A01:2021",
                        confidence="high",
                        remediation_summary="Validate the Origin header against a strict allowlist of trusted origins.",
                        locations=[AffectedLocation(file_path=clean_url)],
                        evidence_redacted=f"ACAO={acao}, ACAC={acac}",
                        evidence_type="http_exchange",
                    )
                )
            else:
                checks_passed += 1

    except Exception as exc:
        return ScannerExecutionResult(
            scanner_name="builtin-web-passive",
            module_name="web_passive",
            status="failed",
            duration_ms=int((time.monotonic() - t0) * 1000),
            checks_applicable=checks_passed + checks_failed + 1,
            checks_passed=checks_passed,
            checks_failed=checks_failed,
            checks_untested=1,
            findings=findings,
            error_message=f"Target request failed: {exc}",
        )

    return ScannerExecutionResult(
        scanner_name="builtin-web-passive",
        module_name="web_passive",
        status="completed",
        scanner_version="1.0.0",
        duration_ms=int((time.monotonic() - t0) * 1000),
        checks_applicable=checks_passed + checks_failed,
        checks_passed=checks_passed,
        checks_failed=checks_failed,
        findings=findings,
    )


def analyze_api_specifications(target_path: Path, exclusions: list[str] | None = None) -> dict[str, Any]:
    """
    Analyze OpenAPI/Swagger specs, Postman collections, and GraphQL files inside a workspace.
    Returns both ScannerExecutionResult and endpoint-level inventory report.
    """
    t0 = time.monotonic()
    excl = set(DEFAULT_EXCLUDED_DIRS) | set(exclusions or [])
    findings: list[NormalizedFinding] = []
    inventory: list[dict[str, Any]] = []
    checks_passed = 0
    checks_failed = 0

    spec_files: list[Path] = []
    for root, dirs, files in os.walk(target_path, followlinks=False):
        dirs[:] = [d for d in dirs if d not in excl]
        for fname in files:
            low = fname.lower()
            if any(k in low for k in ("openapi", "swagger", "postman")) and low.endswith((".json", ".yaml", ".yml")):
                spec_files.append(Path(root) / fname)
            elif low.endswith((".graphql", ".gql")):
                spec_files.append(Path(root) / fname)

    sensitive_fields = {"password", "passwordhash", "password_hash", "secret", "ssn", "cvv", "private_key", "service_role"}

    for sp in spec_files:
        rel = str(sp.relative_to(target_path))
        txt = sp.read_text(encoding="utf-8", errors="ignore")
        if sp.suffix.lower() in (".graphql", ".gql"):
            inventory.append(
                {
                    "endpoint": "/graphql",
                    "method": "POST",
                    "auth_required": "Review Required",
                    "expected_permission": "Role/Directive Guarded",
                    "observed_behavior": f"GraphQL schema file ({rel})",
                    "severity": "info",
                    "remediation": "Ensure introspection is disabled in production and query depth/cost limits are enforced.",
                }
            )
            if "introspection" not in txt.lower():
                checks_passed += 1
            continue

        try:
            doc = json.loads(txt) if sp.suffix.lower() == ".json" else yaml.safe_load(txt)
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue

        # OpenAPI / Swagger
        if "paths" in doc and ("openapi" in doc or "swagger" in doc):
            global_sec = bool(doc.get("security"))
            for srv in doc.get("servers", []) or []:
                s_url = str(srv.get("url", ""))
                if s_url.startswith("http://") and "localhost" not in s_url and "127.0.0.1" not in s_url:
                    checks_failed += 1
                    findings.append(
                        NormalizedFinding(
                            title="OpenAPI Specification Declares Plaintext HTTP Server URL",
                            description=f"Server entry '{s_url}' in {rel} uses HTTP instead of HTTPS.",
                            category="api",
                            module="api",
                            scanner_name="builtin-api",
                            rule_id="API-HTTP-SERVER",
                            severity="medium",
                            cwe_id="CWE-319",
                            owasp_category="API8:2023",
                            confidence="high",
                            remediation_summary="Use HTTPS server URLs in OpenAPI definitions.",
                            locations=[AffectedLocation(file_path=rel)],
                        )
                    )

            for path_str, methods in (doc.get("paths") or {}).items():
                if not isinstance(methods, dict):
                    continue
                for method, op in methods.items():
                    if method.lower() not in ("get", "post", "put", "patch", "delete"):
                        continue
                    op = op or {}
                    has_sec = bool(op.get("security")) if "security" in op else global_sec
                    is_mutating = method.lower() in ("post", "put", "patch", "delete")
                    is_public_ok = any(k in path_str.lower() for k in ("/login", "/signin", "/register", "/health", "/webhook"))

                    sev = "info"
                    rem = "Verify authorization middleware and input schema validation."
                    if is_mutating and not has_sec and not is_public_ok:
                        sev = "high"
                        checks_failed += 1
                        rem = "Add explicit authentication and role/ownership authorization security scheme to this endpoint."
                        findings.append(
                            NormalizedFinding(
                                title=f"Unauthenticated State-Changing API Endpoint: {method.upper()} {path_str}",
                                description=f"OpenAPI spec {rel} defines mutating endpoint {method.upper()} {path_str} without a security requirement.",
                                category="api",
                                module="api",
                                scanner_name="builtin-api",
                                rule_id="API-UNAUTH-MUTATION",
                                severity="high",
                                cvss_score=7.5,
                                cwe_id="CWE-306",
                                owasp_category="API2:2023",
                                confidence="high",
                                remediation_summary=rem,
                                locations=[AffectedLocation(file_path=rel)],
                            )
                        )
                    else:
                        checks_passed += 1

                    # Check excessive data exposure hints in response schemas
                    resp_dump = json.dumps(op.get("responses", {})).lower()
                    exposed_hits = [sf for sf in sensitive_fields if f'"{sf}"' in resp_dump]
                    if exposed_hits:
                        sev = "high"
                        checks_failed += 1
                        findings.append(
                            NormalizedFinding(
                                title=f"Potential Excessive Data Exposure in {method.upper()} {path_str}",
                                description=f"Response schema includes sensitive field names ({', '.join(exposed_hits)}).",
                                category="api",
                                module="api",
                                scanner_name="builtin-api",
                                rule_id="API-EXCESSIVE-DATA",
                                severity="high",
                                cvss_score=7.5,
                                cwe_id="CWE-213",
                                owasp_category="API3:2023",
                                confidence="medium",
                                remediation_summary="Strip sensitive fields from API response DTOs/serializers.",
                                locations=[AffectedLocation(file_path=rel)],
                            )
                        )

                    inventory.append(
                        {
                            "endpoint": path_str,
                            "method": method.upper(),
                            "auth_required": has_sec,
                            "expected_permission": "Authenticated" if has_sec else ("Public Allowed" if is_public_ok else "Auth Missing"),
                            "observed_behavior": str(op.get("summary") or op.get("operationId") or "Defined in OpenAPI"),
                            "severity": sev,
                            "remediation": rem,
                        }
                    )

        # Postman Collection
        elif "item" in doc and "info" in doc:
            def walk_items(items: list[dict[str, Any]]) -> None:
                nonlocal checks_passed, checks_failed
                for it in items:
                    if "item" in it and isinstance(it["item"], list):
                        walk_items(it["item"])
                    req = it.get("request")
                    if isinstance(req, dict):
                        method = str(req.get("method", "GET")).upper()
                        raw_url = req.get("url", {})
                        url_str = raw_url.get("raw", "") if isinstance(raw_url, dict) else str(raw_url)
                        has_auth = bool(req.get("auth") or doc.get("auth"))
                        if method in ("POST", "PUT", "PATCH", "DELETE") and not has_auth:
                            checks_failed += 1
                            sev = "medium"
                        else:
                            checks_passed += 1
                            sev = "info"
                        inventory.append(
                            {
                                "endpoint": url_str or it.get("name", "unknown"),
                                "method": method,
                                "auth_required": has_auth,
                                "expected_permission": "Postman Auth Configured" if has_auth else "Verify Auth",
                                "observed_behavior": str(it.get("name", "Postman request")),
                                "severity": sev,
                                "remediation": "Ensure server enforces authentication & BOLA checks regardless of client collection.",
                            }
                        )

            walk_items(doc.get("item", []))

    result = ScannerExecutionResult(
        scanner_name="builtin-api",
        module_name="api",
        status="completed" if spec_files else "skipped",
        scanner_version="1.0.0",
        duration_ms=int((time.monotonic() - t0) * 1000),
        checks_applicable=checks_passed + checks_failed,
        checks_passed=checks_passed,
        checks_failed=checks_failed,
        findings=findings,
        error_message=None if spec_files else "No OpenAPI, Swagger, Postman, or GraphQL specs found.",
    )
    return {"result": result, "inventory": inventory}
