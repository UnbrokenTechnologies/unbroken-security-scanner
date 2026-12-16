"""External CLI scanner adapters (Semgrep, Gitleaks, TruffleHog, Trivy, OSV-Scanner, Checkov, Hadolint, Syft, npm/pip audit, ZAP, Nuclei, Dependency-Check, MobSF, SonarQube)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from backend.scanner_adapters.bandit_adapter import BanditAdapter
from backend.scanner_adapters.base import BaseScannerAdapter, find_executable
from backend.scanner_engine.models import AffectedLocation, NormalizedFinding, ScannerExecutionResult


class SemgrepAdapter(BaseScannerAdapter):
    name = "semgrep"
    binary_candidates = ["semgrep"]
    module_name = "source_code"

    async def run(self, target_path: Path, config: dict[str, Any] | None = None) -> ScannerExecutionResult:
        exe = find_executable(self.binary_candidates)
        if not exe:
            return self._unavailable_result("Semgrep CE is not installed. On Windows, run via WSL2 or Docker.")
        t0 = time.monotonic()
        offline = bool((config or {}).get("offline", False))
        args = [exe, "scan", "--json", "--quiet", "--config", "auto" if not offline else "p/default", str(target_path)]
        try:
            rc, out, err = await self._exec(args, timeout=int((config or {}).get("timeout_seconds", 300)))
        except TimeoutError as exc:
            return ScannerExecutionResult(scanner_name=self.name, module_name=self.module_name, status="failed", error_message=str(exc))
        duration_ms = int((time.monotonic() - t0) * 1000)
        if rc not in (0, 1) and not out.strip():
            return ScannerExecutionResult(scanner_name=self.name, module_name=self.module_name, status="failed", duration_ms=duration_ms, error_message=self.redact(err))
        data = json.loads(out) if out.strip() else {}
        sev_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
        findings = []
        for res in data.get("results", []):
            extra = res.get("extra", {})
            meta = extra.get("metadata", {})
            cwe_list = meta.get("cwe") or []
            cwe = str(cwe_list[0]).split(":")[0] if isinstance(cwe_list, list) and cwe_list else None
            findings.append(
                NormalizedFinding(
                    title=f"[Semgrep] {res.get('check_id', 'Rule Match')}",
                    description=str(extra.get("message", "")),
                    category="source_code",
                    module="source_code",
                    scanner_name="semgrep",
                    rule_id=str(res.get("check_id", "semgrep-rule")),
                    severity=sev_map.get(str(extra.get("severity", "WARNING")).upper(), "medium"),  # type: ignore[arg-type]
                    cwe_id=cwe,
                    confidence="high",
                    remediation_summary=str(extra.get("fix") or meta.get("fix") or "Review and remediate matched code pattern."),
                    locations=[
                        AffectedLocation(
                            file_path=str(res.get("path", "")),
                            start_line=res.get("start", {}).get("line"),
                            end_line=res.get("end", {}).get("line"),
                            snippet_redacted=self.redact(str(extra.get("lines", ""))),
                        )
                    ],
                    evidence_redacted=self.redact(str(extra.get("lines", ""))),
                )
            )
        return ScannerExecutionResult(
            scanner_name=self.name,
            module_name=self.module_name,
            status="completed",
            duration_ms=duration_ms,
            checks_applicable=max(1, len(findings) + 5),
            checks_passed=5 if not findings else 0,
            checks_failed=len(findings),
            findings=findings,
            raw_output_redacted=self.redact(out[:12000]),
        )


class GitleaksAdapter(BaseScannerAdapter):
    name = "gitleaks"
    binary_candidates = ["gitleaks"]
    version_args = ["version"]
    module_name = "secrets"

    async def run(self, target_path: Path, config: dict[str, Any] | None = None) -> ScannerExecutionResult:
        exe = find_executable(self.binary_candidates)
        if not exe:
            return self._unavailable_result("Gitleaks is not installed. Built-in Secret Scanner will still run.")
        t0 = time.monotonic()
        report_file = target_path.parent / f".gitleaks_{int(time.time())}.json"
        args = [exe, "detect", "--source", str(target_path), "--no-git", "--report-format", "json", "--report-path", str(report_file)]
        try:
            rc, out, err = await self._exec(args, timeout=int((config or {}).get("timeout_seconds", 300)))
            raw = report_file.read_text(encoding="utf-8", errors="replace") if report_file.exists() else "[]"
        finally:
            if report_file.exists():
                report_file.unlink(missing_ok=True)
        duration_ms = int((time.monotonic() - t0) * 1000)
        if rc not in (0, 1):
            return ScannerExecutionResult(scanner_name=self.name, module_name=self.module_name, status="failed", duration_ms=duration_ms, error_message=self.redact(err))
        items = json.loads(raw) if raw.strip() else []
        findings = []
        for it in items:
            findings.append(
                NormalizedFinding(
                    title=f"[Gitleaks] {it.get('Description', it.get('RuleID', 'Secret Detected'))}",
                    description=f"Potential exposed secret detected by Gitleaks rule '{it.get('RuleID')}'. Secret value has been redacted.",
                    category="secret",
                    module="secrets",
                    scanner_name="gitleaks",
                    rule_id=str(it.get("RuleID", "gitleaks")),
                    severity="high",
                    cwe_id="CWE-798",
                    owasp_category="A02:2021",
                    confidence="high",
                    remediation_summary="Revoke and rotate the exposed credential immediately; move secrets to environment variables or an encrypted secret manager.",
                    locations=[AffectedLocation(file_path=str(it.get("File", "")), start_line=it.get("StartLine"), end_line=it.get("EndLine"))],
                    evidence_redacted=self.redact(str(it.get("Match", ""))),
                )
            )
        return ScannerExecutionResult(
            scanner_name=self.name,
            module_name=self.module_name,
            status="completed",
            duration_ms=duration_ms,
            checks_applicable=max(1, len(findings) + 1),
            checks_passed=1 if not findings else 0,
            checks_failed=len(findings),
            findings=findings,
            raw_output_redacted=self.redact(raw[:10000]),
        )


class TruffleHogAdapter(BaseScannerAdapter):
    name = "trufflehog"
    binary_candidates = ["trufflehog"]
    module_name = "secrets"

    async def run(self, target_path: Path, config: dict[str, Any] | None = None) -> ScannerExecutionResult:
        exe = find_executable(self.binary_candidates)
        if not exe:
            return self._unavailable_result("TruffleHog is not installed.")
        t0 = time.monotonic()
        args = [exe, "filesystem", str(target_path), "--json", "--no-update"]
        rc, out, err = await self._exec(args, timeout=int((config or {}).get("timeout_seconds", 300)))
        duration_ms = int((time.monotonic() - t0) * 1000)
        if rc not in (0, 183) and not out.strip():
            return ScannerExecutionResult(scanner_name=self.name, module_name=self.module_name, status="failed", duration_ms=duration_ms, error_message=self.redact(err))
        findings = []
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            det = obj.get("DetectorName", "Secret")
            src = obj.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
            findings.append(
                NormalizedFinding(
                    title=f"[TruffleHog] Exposed {det}",
                    description=f"TruffleHog detected potential {det} credential.",
                    category="secret",
                    module="secrets",
                    scanner_name="trufflehog",
                    rule_id=det,
                    severity="critical" if obj.get("Verified") else "high",
                    cwe_id="CWE-798",
                    confidence="high" if obj.get("Verified") else "medium",
                    remediation_summary="Revoke and rotate the detected secret and purge it from repository history.",
                    locations=[AffectedLocation(file_path=str(src.get("file", "")), start_line=src.get("line"))],
                    evidence_redacted=self.redact(str(obj.get("Redacted", "[REDACTED]"))),
                )
            )
        return ScannerExecutionResult(
            scanner_name=self.name,
            module_name=self.module_name,
            status="completed",
            duration_ms=duration_ms,
            checks_applicable=max(1, len(findings) + 1),
            checks_passed=1 if not findings else 0,
            checks_failed=len(findings),
            findings=findings,
            raw_output_redacted=self.redact(out[:10000]),
        )


class TrivyAdapter(BaseScannerAdapter):
    name = "trivy"
    binary_candidates = ["trivy"]
    module_name = "dependencies"

    async def run(self, target_path: Path, config: dict[str, Any] | None = None) -> ScannerExecutionResult:
        exe = find_executable(self.binary_candidates)
        if not exe:
            return self._unavailable_result("Trivy is not installed. Built-in SCA analyzer covers offline manifest checks.")
        t0 = time.monotonic()
        offline = bool((config or {}).get("offline", False))
        args = [exe, "fs", "--format", "json", "--scanners", "vuln,misconfig,secret", "--quiet"]
        if offline:
            args.append("--offline-scan")
        args.append(str(target_path))
        rc, out, err = await self._exec(args, timeout=int((config or {}).get("timeout_seconds", 300)))
        duration_ms = int((time.monotonic() - t0) * 1000)
        if rc != 0 and not out.strip():
            return ScannerExecutionResult(scanner_name=self.name, module_name=self.module_name, status="failed", duration_ms=duration_ms, error_message=self.redact(err))
        data = json.loads(out) if out.strip() else {}
        sev_map = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "info"}
        findings = []
        for res in data.get("Results", []):
            target = str(res.get("Target", ""))
            for v in res.get("Vulnerabilities", []) or []:
                findings.append(
                    NormalizedFinding(
                        title=f"[Trivy] {v.get('PkgName')} {v.get('InstalledVersion')} ({v.get('VulnerabilityID')})",
                        description=str(v.get("Title") or v.get("Description") or "Vulnerable dependency"),
                        category="dependency",
                        module="dependencies",
                        scanner_name="trivy",
                        rule_id=str(v.get("VulnerabilityID", "TRIVY-CVE")),
                        severity=sev_map.get(str(v.get("Severity", "MEDIUM")).upper(), "medium"),  # type: ignore[arg-type]
                        cve_id=v.get("VulnerabilityID"),
                        owasp_category="A06:2021",
                        confidence="high",
                        remediation_summary=f"Upgrade {v.get('PkgName')} to version {v.get('FixedVersion') or 'latest patched release'}.",
                        locations=[AffectedLocation(file_path=target)],
                    )
                )
            for m in res.get("Misconfigurations", []) or []:
                findings.append(
                    NormalizedFinding(
                        title=f"[Trivy Misconfig] {m.get('Title', m.get('ID'))}",
                        description=str(m.get("Description", "")),
                        category="infrastructure",
                        module="infrastructure",
                        scanner_name="trivy",
                        rule_id=str(m.get("ID", "TRIVY-MISCONFIG")),
                        severity=sev_map.get(str(m.get("Severity", "MEDIUM")).upper(), "medium"),  # type: ignore[arg-type]
                        owasp_category="A05:2021",
                        confidence="high",
                        remediation_summary=str(m.get("Resolution", "Harden infrastructure configuration.")),
                        locations=[AffectedLocation(file_path=target)],
                    )
                )
        return ScannerExecutionResult(
            scanner_name=self.name,
            module_name=self.module_name,
            status="completed",
            duration_ms=duration_ms,
            checks_applicable=max(1, len(findings) + 5),
            checks_passed=5 if not findings else 0,
            checks_failed=len(findings),
            findings=findings,
            raw_output_redacted=self.redact(out[:12000]),
        )


class OSVScannerAdapter(BaseScannerAdapter):
    name = "osv-scanner"
    binary_candidates = ["osv-scanner"]
    module_name = "dependencies"

    async def run(self, target_path: Path, config: dict[str, Any] | None = None) -> ScannerExecutionResult:
        exe = find_executable(self.binary_candidates)
        if not exe:
            return self._unavailable_result("OSV-Scanner is not installed.")
        t0 = time.monotonic()
        args = [exe, "scan", "--format", "json", "-r", str(target_path)]
        rc, out, err = await self._exec(args, timeout=int((config or {}).get("timeout_seconds", 300)))
        duration_ms = int((time.monotonic() - t0) * 1000)
        if rc not in (0, 1) and not out.strip():
            return ScannerExecutionResult(scanner_name=self.name, module_name=self.module_name, status="failed", duration_ms=duration_ms, error_message=self.redact(err))
        data = json.loads(out) if out.strip() else {}
        findings = []
        for res in data.get("results", []):
            src_path = str(res.get("source", {}).get("path", ""))
            for pkg in res.get("packages", []):
                pinfo = pkg.get("package", {})
                for vuln in pkg.get("vulnerabilities", []):
                    findings.append(
                        NormalizedFinding(
                            title=f"[OSV] {pinfo.get('name')}@{pinfo.get('version')} ({vuln.get('id')})",
                            description=str(vuln.get("summary") or vuln.get("details") or "Known OSV advisory"),
                            category="dependency",
                            module="dependencies",
                            scanner_name="osv-scanner",
                            rule_id=str(vuln.get("id", "OSV")),
                            severity="high",
                            cve_id=next((a for a in vuln.get("aliases", []) if str(a).startswith("CVE-")), vuln.get("id")),
                            owasp_category="A06:2021",
                            confidence="high",
                            remediation_summary=f"Upgrade {pinfo.get('name')} to a non-vulnerable version.",
                            locations=[AffectedLocation(file_path=src_path)],
                        )
                    )
        return ScannerExecutionResult(
            scanner_name=self.name,
            module_name=self.module_name,
            status="completed",
            duration_ms=duration_ms,
            checks_applicable=max(1, len(findings) + 2),
            checks_passed=2 if not findings else 0,
            checks_failed=len(findings),
            findings=findings,
            raw_output_redacted=self.redact(out[:10000]),
        )


class CheckovAdapter(BaseScannerAdapter):
    name = "checkov"
    binary_candidates = ["checkov"]
    module_name = "infrastructure"

    async def run(self, target_path: Path, config: dict[str, Any] | None = None) -> ScannerExecutionResult:
        exe = find_executable(self.binary_candidates)
        if not exe:
            return self._unavailable_result("Checkov is not installed.")
        t0 = time.monotonic()
        args = [exe, "-d", str(target_path), "-o", "json", "--quiet"]
        rc, out, err = await self._exec(args, timeout=int((config or {}).get("timeout_seconds", 300)))
        duration_ms = int((time.monotonic() - t0) * 1000)
        if rc not in (0, 1) and not out.strip():
            return ScannerExecutionResult(scanner_name=self.name, module_name=self.module_name, status="failed", duration_ms=duration_ms, error_message=self.redact(err))
        parsed = json.loads(out) if out.strip() else []
        blocks = parsed if isinstance(parsed, list) else [parsed]
        findings = []
        passed = 0
        for blk in blocks:
            results = blk.get("results", {})
            passed += len(results.get("passed_checks", []))
            for fc in results.get("failed_checks", []):
                findings.append(
                    NormalizedFinding(
                        title=f"[Checkov] {fc.get('check_id')}: {fc.get('check_name')}",
                        description=str(fc.get("guideline") or fc.get("check_name") or "IaC misconfiguration"),
                        category="infrastructure",
                        module="infrastructure",
                        scanner_name="checkov",
                        rule_id=str(fc.get("check_id", "CKV")),
                        severity="medium",
                        owasp_category="A05:2021",
                        confidence="high",
                        remediation_summary=f"Apply Checkov remediation guidance for {fc.get('check_id')}.",
                        locations=[
                            AffectedLocation(
                                file_path=str(fc.get("file_path", "")),
                                start_line=(fc.get("file_line_range") or [None])[0],
                            )
                        ],
                    )
                )
        return ScannerExecutionResult(
            scanner_name=self.name,
            module_name=self.module_name,
            status="completed",
            duration_ms=duration_ms,
            checks_applicable=passed + len(findings),
            checks_passed=passed,
            checks_failed=len(findings),
            findings=findings,
            raw_output_redacted=self.redact(out[:10000]),
        )


class HadolintAdapter(BaseScannerAdapter):
    name = "hadolint"
    binary_candidates = ["hadolint"]
    module_name = "infrastructure"

    async def run(self, target_path: Path, config: dict[str, Any] | None = None) -> ScannerExecutionResult:
        exe = find_executable(self.binary_candidates)
        if not exe:
            return self._unavailable_result("Hadolint is not installed.")
        dockerfiles = [p for p in target_path.rglob("Dockerfile*") if "node_modules" not in p.parts]
        if not dockerfiles:
            return ScannerExecutionResult(scanner_name=self.name, module_name=self.module_name, status="skipped", error_message="No Dockerfiles found.")
        t0 = time.monotonic()
        findings = []
        sev_map = {"error": "high", "warning": "medium", "info": "low", "style": "info"}
        for df in dockerfiles:
            rc, out, _ = await self._exec([exe, "-f", "json", str(df)], timeout=60)
            if out.strip():
                for item in json.loads(out):
                    findings.append(
                        NormalizedFinding(
                            title=f"[Hadolint {item.get('code')}] Dockerfile Issue",
                            description=str(item.get("message", "")),
                            category="infrastructure",
                            module="infrastructure",
                            scanner_name="hadolint",
                            rule_id=str(item.get("code", "DL")),
                            severity=sev_map.get(str(item.get("level", "warning")).lower(), "medium"),  # type: ignore[arg-type]
                            confidence="high",
                            remediation_summary=f"Address Hadolint rule {item.get('code')} in Dockerfile.",
                            locations=[AffectedLocation(file_path=str(df.relative_to(target_path)), start_line=item.get("line"))],
                        )
                    )
        return ScannerExecutionResult(
            scanner_name=self.name,
            module_name=self.module_name,
            status="completed",
            duration_ms=int((time.monotonic() - t0) * 1000),
            checks_applicable=max(len(dockerfiles), len(findings)),
            checks_passed=len(dockerfiles) if not findings else 0,
            checks_failed=len(findings),
            findings=findings,
        )


class SyftAdapter(BaseScannerAdapter):
    name = "syft"
    binary_candidates = ["syft"]
    version_args = ["version"]
    module_name = "dependencies"

    async def run(self, target_path: Path, config: dict[str, Any] | None = None) -> ScannerExecutionResult:
        exe = find_executable(self.binary_candidates)
        if not exe:
            return self._unavailable_result("Syft CLI is not installed. Built-in SBOM generator remains available.")
        t0 = time.monotonic()
        rc, out, err = await self._exec([exe, str(target_path), "-o", "cyclonedx-json"], timeout=180)
        duration_ms = int((time.monotonic() - t0) * 1000)
        if rc != 0:
            return ScannerExecutionResult(scanner_name=self.name, module_name=self.module_name, status="failed", duration_ms=duration_ms, error_message=self.redact(err))
        return ScannerExecutionResult(
            scanner_name=self.name,
            module_name=self.module_name,
            status="completed",
            duration_ms=duration_ms,
            checks_applicable=1,
            checks_passed=1,
            raw_output_redacted=self.redact(out[:12000]),
        )


class NpmAuditAdapter(BaseScannerAdapter):
    name = "npm-audit"
    binary_candidates = ["npm", "npm.cmd"]
    module_name = "dependencies"

    async def run(self, target_path: Path, config: dict[str, Any] | None = None) -> ScannerExecutionResult:
        if bool((config or {}).get("offline", False)):
            return ScannerExecutionResult(scanner_name=self.name, module_name=self.module_name, status="skipped", error_message="Skipped in offline scan mode (npm audit requires registry access).")
        exe = find_executable(self.binary_candidates)
        if not exe:
            return self._unavailable_result("npm is not installed.")
        lockfiles = [p for p in target_path.rglob("package-lock.json") if "node_modules" not in p.parts]
        if not lockfiles:
            return ScannerExecutionResult(scanner_name=self.name, module_name=self.module_name, status="skipped", error_message="No package-lock.json found.")
        t0 = time.monotonic()
        findings = []
        for lf in lockfiles[:3]:
            rc, out, err = await self._exec([exe, "audit", "--json"], cwd=lf.parent, timeout=120)
            if out.strip():
                try:
                    data = json.loads(out)
                except json.JSONDecodeError:
                    continue
                for pkg_name, v in (data.get("vulnerabilities") or {}).items():
                    sev = str(v.get("severity", "medium")).lower()
                    if sev not in ("critical", "high", "medium", "low", "info"):
                        sev = "medium"
                    findings.append(
                        NormalizedFinding(
                            title=f"[npm audit] {pkg_name} ({sev})",
                            description=f"npm advisory for {pkg_name} range {v.get('range', '*')}",
                            category="dependency",
                            module="dependencies",
                            scanner_name="npm-audit",
                            rule_id=f"NPM-{pkg_name}",
                            severity=sev,  # type: ignore[arg-type]
                            owasp_category="A06:2021",
                            confidence="high",
                            remediation_summary="Run `npm audit fix` or upgrade the affected package version.",
                            locations=[AffectedLocation(file_path=str(lf.relative_to(target_path)))],
                        )
                    )
        return ScannerExecutionResult(
            scanner_name=self.name,
            module_name=self.module_name,
            status="completed",
            duration_ms=int((time.monotonic() - t0) * 1000),
            checks_applicable=max(len(lockfiles), len(findings)),
            checks_passed=len(lockfiles) if not findings else 0,
            checks_failed=len(findings),
            findings=findings,
        )


class PipAuditAdapter(BaseScannerAdapter):
    name = "pip-audit"
    binary_candidates = ["pip-audit"]
    module_name = "dependencies"

    async def run(self, target_path: Path, config: dict[str, Any] | None = None) -> ScannerExecutionResult:
        if bool((config or {}).get("offline", False)):
            return ScannerExecutionResult(scanner_name=self.name, module_name=self.module_name, status="skipped", error_message="Skipped in offline scan mode.")
        exe = find_executable(self.binary_candidates)
        if not exe:
            return self._unavailable_result("pip-audit is not installed (`pip install pip-audit`).")
        reqs = [p for p in target_path.rglob("requirements*.txt") if ".venv" not in p.parts]
        if not reqs:
            return ScannerExecutionResult(scanner_name=self.name, module_name=self.module_name, status="skipped", error_message="No requirements.txt found.")
        t0 = time.monotonic()
        findings = []
        for req in reqs[:3]:
            rc, out, _ = await self._exec([exe, "-r", str(req), "-f", "json"], timeout=120)
            if out.strip():
                try:
                    data = json.loads(out)
                except json.JSONDecodeError:
                    continue
                for dep in data.get("dependencies", []):
                    for v in dep.get("vulns", []):
                        findings.append(
                            NormalizedFinding(
                                title=f"[pip-audit] {dep.get('name')}=={dep.get('version')} ({v.get('id')})",
                                description=str(v.get("description") or "Python package vulnerability"),
                                category="dependency",
                                module="dependencies",
                                scanner_name="pip-audit",
                                rule_id=str(v.get("id", "PIP-AUDIT")),
                                severity="high",
                                cve_id=v.get("id"),
                                owasp_category="A06:2021",
                                confidence="high",
                                remediation_summary=f"Upgrade {dep.get('name')} to {v.get('fix_versions') or 'a patched version'}.",
                                locations=[AffectedLocation(file_path=str(req.relative_to(target_path)))],
                            )
                        )
        return ScannerExecutionResult(
            scanner_name=self.name,
            module_name=self.module_name,
            status="completed",
            duration_ms=int((time.monotonic() - t0) * 1000),
            checks_applicable=max(len(reqs), len(findings)),
            checks_passed=len(reqs) if not findings else 0,
            checks_failed=len(findings),
            findings=findings,
        )


class StubExternalIntegrationAdapter(BaseScannerAdapter):
    """Adapter for external service/CLI scanners requiring explicit setup (ZAP, Nuclei, Dependency-Check, SonarQube, MobSF)."""

    def __init__(self, name: str, binary_candidates: list[str], module_name: str, install_hint: str) -> None:
        self.name = name
        self.binary_candidates = binary_candidates
        self.module_name = module_name
        self.install_hint = install_hint

    async def run(self, target_path: Path, config: dict[str, Any] | None = None) -> ScannerExecutionResult:
        exe = find_executable(self.binary_candidates)
        if not exe:
            return self._unavailable_result(self.install_hint)
        # Require explicit target URL or server config for dynamic/service scanners
        return ScannerExecutionResult(
            scanner_name=self.name,
            module_name=self.module_name,
            status="skipped",
            checks_untested=1,
            error_message=f"{self.name} binary detected at {exe}, awaiting explicit authorized target/service configuration.",
        )


def get_all_adapters() -> dict[str, BaseScannerAdapter]:
    return {
        "bandit": BanditAdapter(),
        "semgrep": SemgrepAdapter(),
        "gitleaks": GitleaksAdapter(),
        "trufflehog": TruffleHogAdapter(),
        "trivy": TrivyAdapter(),
        "osv-scanner": OSVScannerAdapter(),
        "checkov": CheckovAdapter(),
        "hadolint": HadolintAdapter(),
        "syft": SyftAdapter(),
        "npm-audit": NpmAuditAdapter(),
        "pip-audit": PipAuditAdapter(),
        "zap": StubExternalIntegrationAdapter("zap", ["zap.bat", "zap.sh", "zaproxy"], "web_passive", "OWASP ZAP is not installed."),
        "nuclei": StubExternalIntegrationAdapter("nuclei", ["nuclei"], "web_passive", "Nuclei is not installed."),
        "dependency-check": StubExternalIntegrationAdapter("dependency-check", ["dependency-check.bat", "dependency-check"], "dependencies", "OWASP Dependency-Check is not installed."),
        "sonarqube": StubExternalIntegrationAdapter("sonarqube", ["sonar-scanner", "sonar-scanner.bat"], "source_code", "sonar-scanner CLI is not installed."),
        "mobsf": StubExternalIntegrationAdapter("mobsf", ["mobsf"], "mobile", "MobSF server is not configured. Built-in APK & Flutter static analyzer remains active."),
    }
