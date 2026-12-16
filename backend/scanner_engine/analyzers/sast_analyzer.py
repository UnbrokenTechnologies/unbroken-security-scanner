"""Built-in Multi-Language SAST & Configuration Static Analyzer."""

from __future__ import annotations

import ast
import os
import re
import time
from pathlib import Path
from typing import Any

from backend.scanner_engine.detector import DEFAULT_EXCLUDED_DIRS
from backend.scanner_engine.models import AffectedLocation, NormalizedFinding, ScannerExecutionResult
from backend.security.redaction import redact_secrets


PATTERN_RULES: list[dict[str, Any]] = [
    {
        "id": "SAST-JS-DANGEROUS-HTML",
        "extensions": {".js", ".jsx", ".ts", ".tsx"},
        "pattern": re.compile(r"dangerouslySetInnerHTML\s*=\s*\{"),
        "title": "Potential Cross-Site Scripting (XSS) via dangerouslySetInnerHTML",
        "description": "Direct HTML injection into React DOM via dangerouslySetInnerHTML can execute arbitrary scripts if input is unsanitized.",
        "category": "source_code",
        "severity": "high",
        "cvss": 7.4,
        "cwe": "CWE-79",
        "owasp": "A03:2021",
        "remediation": "Sanitize HTML using DOMPurify (`DOMPurify.sanitize(html)`) or render structured React components instead.",
    },
    {
        "id": "SAST-JS-INNERHTML",
        "extensions": {".js", ".jsx", ".ts", ".tsx"},
        "pattern": re.compile(r"\.innerHTML\s*="),
        "title": "Unsafe DOM Assignment via innerHTML",
        "description": "Assigning dynamic data to innerHTML enables DOM-based XSS.",
        "category": "source_code",
        "severity": "high",
        "cvss": 7.2,
        "cwe": "CWE-79",
        "owasp": "A03:2021",
        "remediation": "Use `textContent` or sanitize content before DOM insertion.",
    },
    {
        "id": "SAST-JS-EVAL",
        "extensions": {".js", ".jsx", ".ts", ".tsx", ".mjs"},
        "pattern": re.compile(r"\b(?:eval|new\s+Function)\s*\("),
        "title": "Dynamic Code Execution via eval() or new Function()",
        "description": "Dynamic JavaScript code evaluation can lead to remote code execution or XSS.",
        "category": "source_code",
        "severity": "high",
        "cvss": 8.1,
        "cwe": "CWE-95",
        "owasp": "A03:2021",
        "remediation": "Avoid eval/new Function and use safe JSON.parse or explicit mapping tables.",
    },
    {
        "id": "SAST-JS-CHILD-EXEC",
        "extensions": {".js", ".ts", ".mjs", ".cjs"},
        "pattern": re.compile(r"\bchild_process\b.*\bexec(?:Sync)?\s*\(|\bexec\s*\(\s*`[^`]*\$\{"),
        "title": "Potential OS Command Injection via child_process.exec",
        "description": "Using shell-invoking exec() with interpolated strings allows command injection.",
        "category": "source_code",
        "severity": "critical",
        "cvss": 9.0,
        "cwe": "CWE-78",
        "owasp": "A03:2021",
        "remediation": "Use `execFile` or `spawn` with an argument array and `shell: false`.",
    },
    {
        "id": "SAST-TLS-NO-VERIFY",
        "extensions": {".js", ".ts", ".py", ".php", ".dart", ".java", ".cs"},
        "pattern": re.compile(r"rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"),
        "title": "TLS Certificate Validation Disabled",
        "description": "Disabling TLS certificate verification exposes connections to Man-in-the-Middle attacks.",
        "category": "configuration",
        "severity": "high",
        "cvss": 7.4,
        "cwe": "CWE-295",
        "owasp": "A02:2021",
        "remediation": "Enable TLS verification (`verify=True` / `rejectUnauthorized: true`) and configure trusted CA certificates properly.",
        "fix_pair": ("verify=False", "verify=True"),
    },
    {
        "id": "SAST-CORS-WILDCARD-CREDS",
        "extensions": {".js", ".ts", ".py", ".php", ".java", ".cs"},
        "pattern": re.compile(r"(?i)(?:allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]|Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*['\"])"),
        "title": "Overly Permissive CORS Wildcard Origin (*)",
        "description": "Wildcard CORS origins permit any website to read responses from this API.",
        "category": "configuration",
        "severity": "medium",
        "cvss": 5.8,
        "cwe": "CWE-942",
        "owasp": "A05:2021",
        "remediation": "Restrict CORS allowed origins to an explicit allowlist of trusted domains.",
    },
    {
        "id": "SAST-SQL-STRING-CONCAT",
        "extensions": {".js", ".ts", ".py", ".php", ".java", ".cs"},
        "pattern": re.compile(r"(?i)(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^;\n]*(?:\+\s*\w+|\$\{[^}]+\}|%\s*\(|f['\"].*\{)"),
        "title": "Potential SQL Injection via Dynamic Query Construction",
        "description": "SQL query appears to be built using string concatenation or template interpolation instead of parameterized bindings.",
        "category": "source_code",
        "severity": "critical",
        "cvss": 9.1,
        "cwe": "CWE-89",
        "owasp": "A03:2021",
        "remediation": "Use parameterized queries, prepared statements, or ORM query builders.",
    },
    {
        "id": "SAST-JWT-ALG-NONE",
        "extensions": {".js", ".ts", ".py", ".php", ".java"},
        "pattern": re.compile(r"(?i)algorithms?\s*[:=]\s*\[?\s*['\"]none['\"]|verify_signature['\"]?\s*:\s*False"),
        "title": "Insecure JWT Verification (alg=none or signature verification disabled)",
        "description": "Allowing unsigned JWTs or skipping signature verification allows attackers to forge arbitrary user identities.",
        "category": "auth_authz",
        "severity": "critical",
        "cvss": 9.8,
        "cwe": "CWE-347",
        "owasp": "A07:2021",
        "remediation": "Enforce strong signature algorithms (HS256/RS256/EdDSA) and always verify JWT signatures and `exp` claims.",
    },
    {
        "id": "SAST-WEAK-HASH",
        "extensions": {".js", ".ts", ".py", ".php", ".java", ".cs", ".dart"},
        "pattern": re.compile(r"(?i)(?:hashlib\.(?:md5|sha1)|createHash\(\s*['\"](?:md5|sha1)['\"]|\bmd5\s*\()"),
        "title": "Weak Cryptographic Hash Algorithm (MD5 / SHA-1)",
        "description": "MD5 and SHA-1 are cryptographically broken and unsafe for passwords, tokens, or integrity verification.",
        "category": "source_code",
        "severity": "medium",
        "cvss": 5.3,
        "cwe": "CWE-328",
        "owasp": "A02:2021",
        "remediation": "Use SHA-256/SHA-3 for digests and Argon2id/bcrypt/PBKDF2 for password hashing.",
    },
    {
        "id": "SAST-DEBUG-ENABLED",
        "extensions": {".py", ".js", ".ts", ".env", ".php", ".yaml", ".yml", ".json"},
        "pattern": re.compile(r"(?i)\b(?:DEBUG\s*=\s*True|APP_DEBUG\s*=\s*true|NODE_ENV\s*=\s*['\"]?development)"),
        "title": "Debug Mode Enabled in Application Configuration",
        "description": "Debug mode can expose stack traces, environment variables, and internal state to attackers.",
        "category": "configuration",
        "severity": "medium",
        "cvss": 5.3,
        "cwe": "CWE-489",
        "owasp": "A05:2021",
        "remediation": "Ensure DEBUG=False / APP_DEBUG=false in production configurations.",
        "fix_pair": ("DEBUG = True", "DEBUG = False"),
    },
    {
        "id": "SAST-PHP-UNSERIALIZE",
        "extensions": {".php"},
        "pattern": re.compile(r"\bunserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
        "title": "PHP Object Injection via unserialize() on User Input",
        "description": "Calling unserialize() on untrusted HTTP input can lead to remote code execution.",
        "category": "source_code",
        "severity": "critical",
        "cvss": 9.8,
        "cwe": "CWE-502",
        "owasp": "A08:2021",
        "remediation": "Use `json_decode()` instead of `unserialize()`.",
    },
    {
        "id": "SAST-NEXT-PUBLIC-SECRET",
        "extensions": {".js", ".jsx", ".ts", ".tsx", ".env"},
        "pattern": re.compile(r"NEXT_PUBLIC_.*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|ADMIN_KEY)"),
        "title": "Sensitive Variable Exposed via NEXT_PUBLIC_ Prefix",
        "description": "Variables prefixed with NEXT_PUBLIC_ are bundled into client-side JavaScript and visible to every browser user.",
        "category": "secret",
        "severity": "critical",
        "cvss": 9.1,
        "cwe": "CWE-200",
        "owasp": "A02:2021",
        "remediation": "Remove the NEXT_PUBLIC_ prefix and access sensitive keys exclusively in server-side routes/actions.",
    },
]


def _scan_python_ast(file_path: Path, rel_path: str, content: str) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    try:
        tree = ast.parse(content, filename=rel_path)
    except SyntaxError:
        return findings

    lines = content.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                val = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                func_name = f"{val}.{node.func.attr}" if val else node.func.attr

            lineno = getattr(node, "lineno", 1)
            snippet = redact_secrets(lines[lineno - 1].strip()[:240]) if 0 < lineno <= len(lines) else ""

            if func_name in ("eval", "exec"):
                findings.append(
                    NormalizedFinding(
                        title=f"Unsafe Python Code Execution via {func_name}()",
                        description=f"AST detected call to {func_name}() which executes arbitrary Python code.",
                        category="source_code",
                        module="source_code",
                        scanner_name="builtin-sast",
                        rule_id="SAST-PY-EVAL-EXEC",
                        severity="high",
                        cvss_score=8.1,
                        cwe_id="CWE-95",
                        owasp_category="A03:2021",
                        confidence="high",
                        remediation_summary="Use ast.literal_eval() for literals or explicit dispatch logic.",
                        locations=[AffectedLocation(file_path=rel_path, start_line=lineno, snippet_redacted=snippet)],
                        evidence_redacted=snippet,
                    )
                )
            elif func_name in ("pickle.loads", "pickle.load", "marshal.loads"):
                findings.append(
                    NormalizedFinding(
                        title=f"Unsafe Deserialization via {func_name}()",
                        description="Deserializing untrusted data with pickle/marshal allows arbitrary code execution.",
                        category="source_code",
                        module="source_code",
                        scanner_name="builtin-sast",
                        rule_id="SAST-PY-PICKLE",
                        severity="high",
                        cvss_score=8.8,
                        cwe_id="CWE-502",
                        owasp_category="A08:2021",
                        confidence="high",
                        remediation_summary="Use JSON or Pydantic validation for untrusted serialized payloads.",
                        locations=[AffectedLocation(file_path=rel_path, start_line=lineno, snippet_redacted=snippet)],
                        evidence_redacted=snippet,
                    )
                )
            elif func_name == "yaml.load":
                has_safe = any(
                    kw.arg == "Loader" and isinstance(kw.value, ast.Attribute) and "Safe" in kw.value.attr
                    for kw in node.keywords
                )
                if not has_safe:
                    findings.append(
                        NormalizedFinding(
                            title="Unsafe YAML Deserialization (yaml.load without SafeLoader)",
                            description="yaml.load() without SafeLoader can instantiate arbitrary Python objects.",
                            category="source_code",
                            module="source_code",
                            scanner_name="builtin-sast",
                            rule_id="SAST-PY-YAML-LOAD",
                            severity="high",
                            cvss_score=8.1,
                            cwe_id="CWE-502",
                            owasp_category="A08:2021",
                            confidence="high",
                            remediation_summary="Replace yaml.load(...) with yaml.safe_load(...).",
                            locations=[AffectedLocation(file_path=rel_path, start_line=lineno, snippet_redacted=snippet)],
                            evidence_redacted=snippet,
                            proposed_fix_original="yaml.load(",
                            proposed_fix_replacement="yaml.safe_load(",
                        )
                    )
            elif func_name.startswith("subprocess.") or func_name == "os.system":
                shell_true = any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                )
                if shell_true or func_name == "os.system":
                    findings.append(
                        NormalizedFinding(
                            title=f"Command Injection Risk via {func_name} (shell=True)",
                            description="Executing subprocesses through an OS shell allows command injection if arguments are untrusted.",
                            category="source_code",
                            module="source_code",
                            scanner_name="builtin-sast",
                            rule_id="SAST-PY-SHELL-TRUE",
                            severity="critical",
                            cvss_score=9.0,
                            cwe_id="CWE-78",
                            owasp_category="A03:2021",
                            confidence="high",
                            remediation_summary="Pass an explicit list of arguments with `shell=False`.",
                            locations=[AffectedLocation(file_path=rel_path, start_line=lineno, snippet_redacted=snippet)],
                            evidence_redacted=snippet,
                            proposed_fix_original="shell=True",
                            proposed_fix_replacement="shell=False",
                        )
                    )
    return findings


def _scan_dockerfile(rel_path: str, content: str) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    lines = content.splitlines()
    has_non_root_user = False
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        upper = stripped.upper()
        if upper.startswith("FROM ") and ":LATEST" in upper:
            findings.append(
                NormalizedFinding(
                    title="Dockerfile Uses Mutable ':latest' Base Image Tag",
                    description="Using ':latest' makes builds non-reproducible and can pull unvetted updates.",
                    category="infrastructure",
                    module="infrastructure",
                    scanner_name="builtin-sast",
                    rule_id="INFRA-DOCKER-LATEST",
                    severity="low",
                    cvss_score=3.7,
                    cwe_id="CWE-1104",
                    owasp_category="A05:2021",
                    confidence="high",
                    remediation_summary="Pin base images to an explicit version tag and SHA256 digest.",
                    locations=[AffectedLocation(file_path=rel_path, start_line=idx, snippet_redacted=stripped)],
                    evidence_redacted=stripped,
                )
            )
        if upper.startswith("USER "):
            user_val = stripped.split(None, 1)[1].strip().lower()
            if user_val not in ("root", "0"):
                has_non_root_user = True
    if lines and not has_non_root_user:
        findings.append(
            NormalizedFinding(
                title="Container Runs as Root User (No Non-Root USER Directive)",
                description="Dockerfile does not drop privileges to a non-root USER.",
                category="infrastructure",
                module="infrastructure",
                scanner_name="builtin-sast",
                rule_id="INFRA-DOCKER-ROOT",
                severity="medium",
                cvss_score=5.5,
                cwe_id="CWE-250",
                owasp_category="A05:2021",
                confidence="high",
                remediation_summary="Create a dedicated unprivileged user and set `USER appuser` before CMD/ENTRYPOINT.",
                locations=[AffectedLocation(file_path=rel_path, start_line=1)],
            )
        )
    return findings


def run_builtin_sast_scan(target_path: Path, exclusions: list[str] | None = None) -> ScannerExecutionResult:
    t0 = time.monotonic()
    excl = set(DEFAULT_EXCLUDED_DIRS) | set(exclusions or [])
    findings: list[NormalizedFinding] = []
    files_scanned = 0
    seen: set[str] = set()

    for root, dirs, files in os.walk(target_path, followlinks=False):
        dirs[:] = [d for d in dirs if d not in excl]
        for fname in files:
            fp = Path(root) / fname
            if fp.is_symlink() or fp.stat().st_size > 2 * 1024 * 1024:
                continue
            rel_path = str(fp.relative_to(target_path))
            suffix = fp.suffix.lower()

            if fname.lower().startswith("dockerfile"):
                files_scanned += 1
                txt = fp.read_text(encoding="utf-8", errors="ignore")
                for f in _scan_dockerfile(rel_path, txt):
                    h = f.compute_fingerprint()
                    if h not in seen:
                        seen.add(h)
                        findings.append(f)
                continue

            if suffix not in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".php", ".java", ".cs", ".dart", ".yaml", ".yml", ".json", ".env"}:
                continue

            files_scanned += 1
            txt = fp.read_text(encoding="utf-8", errors="ignore")

            if suffix == ".py":
                for f in _scan_python_ast(fp, rel_path, txt):
                    h = f.compute_fingerprint()
                    if h not in seen:
                        seen.add(h)
                        findings.append(f)

            lines = txt.splitlines()
            for idx, line in enumerate(lines, start=1):
                if len(line) > 2000:
                    continue
                if "re.compile(" in line or '"fix_pair"' in line:
                    continue
                for rule in PATTERN_RULES:
                    if suffix not in rule["extensions"] and not (fname.lower().startswith(".env") and ".env" in rule["extensions"]):
                        continue
                    if rule["pattern"].search(line):
                        snippet = redact_secrets(line.strip()[:280])
                        orig, repl = rule.get("fix_pair", (None, None))
                        f = NormalizedFinding(
                            title=rule["title"],
                            description=rule["description"],
                            category=rule["category"],
                            module="source_code" if rule["category"] == "source_code" else rule["category"],
                            scanner_name="builtin-sast",
                            rule_id=rule["id"],
                            severity=rule["severity"],
                            cvss_score=rule["cvss"],
                            cwe_id=rule["cwe"],
                            owasp_category=rule["owasp"],
                            confidence="medium",
                            remediation_summary=rule["remediation"],
                            locations=[AffectedLocation(file_path=rel_path, start_line=idx, snippet_redacted=snippet)],
                            evidence_redacted=snippet,
                            proposed_fix_original=orig,
                            proposed_fix_replacement=repl,
                        )
                        h = f.compute_fingerprint()
                        if h not in seen:
                            seen.add(h)
                            findings.append(f)

    return ScannerExecutionResult(
        scanner_name="builtin-sast",
        module_name="source_code",
        status="completed",
        scanner_version="1.0.0",
        duration_ms=int((time.monotonic() - t0) * 1000),
        checks_applicable=max(1, files_scanned),
        checks_passed=max(0, files_scanned - len({loc.file_path for f in findings for loc in f.locations})),
        checks_failed=len(findings),
        findings=findings,
    )
