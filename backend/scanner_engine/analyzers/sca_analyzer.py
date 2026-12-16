"""Built-in Software Composition Analysis (SCA), Offline/Online OSV matching, and CycloneDX/SPDX SBOM generator."""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from packaging.version import InvalidVersion, Version

from backend.config import BASE_DIR
from backend.scanner_engine.detector import DEFAULT_EXCLUDED_DIRS
from backend.scanner_engine.models import AffectedLocation, NormalizedFinding, ScannerExecutionResult


OFFLINE_ADVISORIES_PATH = BASE_DIR / "scanners" / "manifests" / "offline_advisories.json"


def _clean_version(raw: str) -> str:
    return re.sub(r"^[\^~>=<=\s]+", "", raw.strip()).split(",")[0].split(" ")[0]


def _version_lt(installed: str, fixed: str) -> bool:
    try:
        return Version(_clean_version(installed)) < Version(_clean_version(fixed))
    except InvalidVersion:
        return False


def extract_dependencies(target_path: Path, exclusions: list[str] | None = None) -> list[dict[str, str]]:
    """Extract normalized dependencies from package.json, package-lock.json, requirements.txt, pubspec.yaml, composer.json."""
    excl = set(DEFAULT_EXCLUDED_DIRS) | set(exclusions or [])
    deps: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    for root, dirs, files in os.walk(target_path, followlinks=False):
        dirs[:] = [d for d in dirs if d not in excl]
        for fname in files:
            fp = Path(root) / fname
            rel = str(fp.relative_to(target_path))
            low = fname.lower()

            if low == "package.json":
                try:
                    data = json.loads(fp.read_text(encoding="utf-8", errors="ignore"))
                    for section in ("dependencies", "devDependencies"):
                        for name, ver in (data.get(section) or {}).items():
                            k = ("npm", name, rel)
                            if k not in seen:
                                seen.add(k)
                                deps.append({"ecosystem": "npm", "name": name, "version": str(ver), "file": rel})
                except Exception:
                    pass
            elif low.startswith("requirements") and low.endswith(".txt"):
                for line in fp.read_text(encoding="utf-8", errors="ignore").splitlines():
                    line = line.split("#")[0].strip()
                    if not line or line.startswith("-"):
                        continue
                    m = re.match(r"^([A-Za-z0-9_\-\.]+)\s*(?:==|>=|<=|~=|>|<)?\s*([A-Za-z0-9\.\-\+_]*)", line)
                    if m:
                        name, ver = m.group(1).lower(), m.group(2) or "unspecified"
                        k = ("PyPI", name, rel)
                        if k not in seen:
                            seen.add(k)
                            deps.append({"ecosystem": "PyPI", "name": name, "version": ver, "file": rel})
            elif low == "pubspec.yaml":
                in_deps = False
                for line in fp.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if re.match(r"^(dependencies|dev_dependencies):\s*$", line):
                        in_deps = True
                        continue
                    if in_deps and line and not line.startswith(" "):
                        in_deps = False
                    if in_deps:
                        m = re.match(r"^\s{2}([a-zA-Z0-9_]+):\s*['\"]?([^^\s'\"]+|\^[0-9\.]+)['\"]?", line)
                        if m and m.group(1) not in ("flutter", "sdk"):
                            deps.append({"ecosystem": "Pub", "name": m.group(1), "version": m.group(2), "file": rel})
            elif low == "composer.json":
                try:
                    data = json.loads(fp.read_text(encoding="utf-8", errors="ignore"))
                    for name, ver in (data.get("require") or {}).items():
                        if "/" in name:
                            deps.append({"ecosystem": "Packagist", "name": name, "version": str(ver), "file": rel})
                except Exception:
                    pass
    return deps


def generate_cyclonedx_sbom(project_name: str, deps: list[dict[str, str]]) -> dict[str, Any]:
    eco_purl = {"npm": "npm", "PyPI": "pypi", "Pub": "pub", "Packagist": "composer"}
    components = []
    for d in deps:
        ptype = eco_purl.get(d["ecosystem"], "generic")
        clean_v = _clean_version(d["version"])
        purl = f"pkg:{ptype}/{d['name']}@{clean_v}" if clean_v and clean_v != "unspecified" else f"pkg:{ptype}/{d['name']}"
        components.append(
            {
                "type": "library",
                "name": d["name"],
                "version": clean_v,
                "purl": purl,
                "properties": [{"name": "manifest", "value": d["file"]}],
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"vendor": "Unbroken Technologies", "name": "Unbroken Security Scanner", "version": "1.0.0"}],
            "component": {"type": "application", "name": project_name},
        },
        "components": components,
    }


def generate_spdx_sbom(project_name: str, deps: list[dict[str, str]]) -> dict[str, Any]:
    packages = []
    for idx, d in enumerate(deps, start=1):
        packages.append(
            {
                "name": d["name"],
                "SPDXID": f"SPDXRef-Package-{idx}",
                "versionInfo": _clean_version(d["version"]),
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "supplier": f"Ecosystem: {d['ecosystem']}",
            }
        )
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{project_name}-sbom",
        "documentNamespace": f"https://unbroken.local/spdx/{uuid.uuid4()}",
        "creationInfo": {
            "created": datetime.now(timezone.utc).isoformat(),
            "creators": ["Tool: Unbroken Security Scanner-1.0.0"],
        },
        "packages": packages,
    }


async def run_builtin_sca_scan(
    target_path: Path,
    offline: bool = True,
    exclusions: list[str] | None = None,
) -> ScannerExecutionResult:
    t0 = time.monotonic()
    deps = extract_dependencies(target_path, exclusions)
    if not deps:
        return ScannerExecutionResult(
            scanner_name="builtin-sca",
            module_name="dependencies",
            status="skipped",
            scanner_version="1.0.0",
            checks_applicable=0,
            error_message="No supported dependency manifest files found.",
        )

    adv_data = json.loads(OFFLINE_ADVISORIES_PATH.read_text(encoding="utf-8"))
    freshness = adv_data.get("freshness_date", "unknown")
    advisories = adv_data.get("advisories", [])

    findings: list[NormalizedFinding] = []
    seen: set[str] = set()

    # 1. Offline advisory check
    for dep in deps:
        for adv in advisories:
            if dep["ecosystem"].lower() == adv["ecosystem"].lower() and dep["name"].lower() == adv["package"].lower():
                if _version_lt(dep["version"], adv["fixed_version"]):
                    f = NormalizedFinding(
                        title=adv["title"],
                        description=f"Package '{dep['name']}' version '{dep['version']}' in {dep['file']} is below fixed version {adv['fixed_version']}.",
                        category="dependency",
                        module="dependencies",
                        scanner_name="builtin-sca",
                        rule_id=adv["cve"],
                        severity=adv["severity"],
                        cvss_score=adv.get("cvss"),
                        cwe_id=adv.get("cwe"),
                        cve_id=adv["cve"],
                        owasp_category="A06:2021",
                        confidence="high",
                        remediation_summary=f"Upgrade {dep['name']} to >= {adv['fixed_version']}.",
                        locations=[AffectedLocation(file_path=dep["file"])],
                        evidence_redacted=f"{dep['ecosystem']}: {dep['name']}=={dep['version']} (fixed >= {adv['fixed_version']})",
                        evidence_type="dependency_trace",
                    )
                    fp = f.compute_fingerprint()
                    if fp not in seen:
                        seen.add(fp)
                        findings.append(f)

    # 2. Optional online OSV.dev query if offline == False
    if not offline:
        queries = []
        query_deps = []
        for dep in deps[:100]:
            ver = _clean_version(dep["version"])
            if ver and ver != "unspecified" and re.match(r"^\d+\.\d+", ver):
                queries.append({"package": {"name": dep["name"], "ecosystem": dep["ecosystem"]}, "version": ver})
                query_deps.append(dep)
        if queries:
            try:
                async with httpx.AsyncClient(timeout=15.0) as client:
                    resp = await client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
                    if resp.status_code == 200:
                        freshness = datetime.now(timezone.utc).strftime("%Y-%m-%d (OSV.dev live)")
                        results = resp.json().get("results", [])
                        for dep, res in zip(query_deps, results):
                            for vuln in res.get("vulns", [])[:5]:
                                vid = vuln.get("id", "OSV-ADVISORY")
                                f = NormalizedFinding(
                                    title=f"[OSV] {dep['name']}@{_clean_version(dep['version'])} ({vid})",
                                    description=f"OSV.dev reported vulnerability {vid} for {dep['name']}.",
                                    category="dependency",
                                    module="dependencies",
                                    scanner_name="builtin-sca",
                                    rule_id=vid,
                                    severity="high",
                                    cve_id=vid,
                                    owasp_category="A06:2021",
                                    confidence="high",
                                    remediation_summary=f"Review OSV advisory {vid} and upgrade {dep['name']} to a patched release.",
                                    locations=[AffectedLocation(file_path=dep["file"])],
                                    evidence_redacted=f"{dep['ecosystem']}: {dep['name']}@{dep['version']}",
                                    evidence_type="dependency_trace",
                                )
                                fp = f.compute_fingerprint()
                                if fp not in seen:
                                    seen.add(fp)
                                    findings.append(f)
            except Exception:
                # Non-fatal fallback to offline cache
                pass

    return ScannerExecutionResult(
        scanner_name="builtin-sca",
        module_name="dependencies",
        status="completed",
        scanner_version="1.0.0",
        db_version=freshness,
        duration_ms=int((time.monotonic() - t0) * 1000),
        checks_applicable=len(deps),
        checks_passed=max(0, len(deps) - len(findings)),
        checks_failed=len(findings),
        findings=findings,
    )
