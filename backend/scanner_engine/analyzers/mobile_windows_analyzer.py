"""Mobile (Android APK & Flutter) and Windows Desktop (EXE/MSI) Static Security Analyzers."""

from __future__ import annotations

import os
import re
import struct
import time
import zipfile
from pathlib import Path
from typing import Any

from backend.scanner_engine.detector import DEFAULT_EXCLUDED_DIRS
from backend.scanner_engine.models import AffectedLocation, NormalizedFinding, ScannerExecutionResult
from backend.security.redaction import redact_secrets


def _extract_utf16_ascii_strings(data: bytes, min_len: int = 5) -> list[str]:
    ascii_hits = [m.decode("ascii", errors="ignore") for m in re.findall(rb"[ -~]{5,200}", data)]
    utf16_hits = [m.decode("utf-16le", errors="ignore") for m in re.findall(rb"(?:[ -~]\x00){5,200}", data)]
    return ascii_hits + utf16_hits


def run_mobile_static_scan(target_path: Path, exclusions: list[str] | None = None) -> ScannerExecutionResult:
    """
    Static security analysis for Android APK files (no Android Studio/emulator required)
    and Flutter/Dart projects, mapped to OWASP MASVS.
    """
    t0 = time.monotonic()
    excl = set(DEFAULT_EXCLUDED_DIRS) | set(exclusions or [])
    findings: list[NormalizedFinding] = []
    checks_passed = 0
    checks_failed = 0

    apks = [p for p in target_path.rglob("*.apk") if not any(part in excl for part in p.parts)]
    dart_files = [p for p in target_path.rglob("*.dart") if not any(part in excl for part in p.parts)]
    manifests = [p for p in target_path.rglob("AndroidManifest.xml") if not any(part in excl for part in p.parts)]

    if not (apks or dart_files or manifests):
        return ScannerExecutionResult(
            scanner_name="builtin-mobile",
            module_name="mobile",
            status="skipped",
            scanner_version="1.0.0",
            error_message="No Android APK, AndroidManifest.xml, or Flutter Dart files found.",
        )

    # 1. Analyze APK archives statically
    for apk in apks:
        rel = str(apk.relative_to(target_path))
        try:
            with zipfile.ZipFile(apk, "r") as zf:
                names = zf.namelist()
                has_manifest = "AndroidManifest.xml" in names
                has_sig = any(n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC")) for n in names)
                if not has_manifest:
                    checks_failed += 1
                    findings.append(
                        NormalizedFinding(
                            title="APK Missing AndroidManifest.xml",
                            description=f"Archive {rel} does not contain AndroidManifest.xml.",
                            category="source_code",
                            module="mobile",
                            scanner_name="builtin-mobile",
                            rule_id="MOB-APK-NO-MANIFEST",
                            severity="medium",
                            owasp_category="MASVS-PLATFORM-1",
                            confidence="high",
                            remediation_summary="Verify valid APK build packaging.",
                            locations=[AffectedLocation(file_path=rel)],
                        )
                    )
                else:
                    checks_passed += 1
                    manifest_bytes = zf.read("AndroidManifest.xml")
                    strings = " ".join(_extract_utf16_ascii_strings(manifest_bytes))
                    if "debuggable" in strings and "android:debuggable" in strings:
                        checks_failed += 1
                        findings.append(
                            NormalizedFinding(
                                title="Android APK Manifest References Debuggable Attribute",
                                description=f"AndroidManifest.xml inside {rel} contains debuggable markers; verify release build has debuggable=false.",
                                category="configuration",
                                module="mobile",
                                scanner_name="builtin-mobile",
                                rule_id="MOB-APK-DEBUGGABLE",
                                severity="medium",
                                cwe_id="CWE-489",
                                owasp_category="MASVS-CODE-2",
                                confidence="medium",
                                remediation_summary="Set `android:debuggable=\"false\"` in release builds.",
                                locations=[AffectedLocation(file_path=f"{rel}!/AndroidManifest.xml")],
                            )
                        )
                    if "usesCleartextTraffic" in strings:
                        checks_failed += 1
                        findings.append(
                            NormalizedFinding(
                                title="Android APK Cleartext Traffic Configuration Detected",
                                description=f"AndroidManifest.xml in {rel} references usesCleartextTraffic.",
                                category="configuration",
                                module="mobile",
                                scanner_name="builtin-mobile",
                                rule_id="MOB-APK-CLEARTEXT",
                                severity="medium",
                                cwe_id="CWE-319",
                                owasp_category="MASVS-NETWORK-1",
                                confidence="medium",
                                remediation_summary="Disable cleartext HTTP (`android:usesCleartextTraffic=\"false\"`) and enforce HTTPS.",
                                locations=[AffectedLocation(file_path=f"{rel}!/AndroidManifest.xml")],
                            )
                        )

                if not has_sig:
                    checks_failed += 1
                    findings.append(
                        NormalizedFinding(
                            title="Unsigned Android APK (No v1 META-INF Signature Block)",
                            description=f"No RSA/DSA/EC signature block found in META-INF of {rel} (verify APK Signature Scheme v2/v3 if applicable).",
                            category="configuration",
                            module="mobile",
                            scanner_name="builtin-mobile",
                            rule_id="MOB-APK-SIGNATURE",
                            severity="low",
                            owasp_category="MASVS-CODE-2",
                            confidence="medium",
                            remediation_summary="Sign release APKs with a secure keystore using apksigner (v2/v3).",
                            locations=[AffectedLocation(file_path=rel)],
                        )
                    )
                else:
                    checks_passed += 1
        except zipfile.BadZipFile:
            checks_failed += 1

    # 2. Analyze plain XML AndroidManifest.xml files in Flutter/Android projects
    for mf in manifests:
        rel = str(mf.relative_to(target_path))
        txt = mf.read_text(encoding="utf-8", errors="ignore")
        if 'android:usesCleartextTraffic="true"' in txt:
            checks_failed += 1
            findings.append(
                NormalizedFinding(
                    title="AndroidManifest Allows Cleartext HTTP Traffic",
                    description=f"{rel} sets `android:usesCleartextTraffic=\"true\"`.",
                    category="configuration",
                    module="mobile",
                    scanner_name="builtin-mobile",
                    rule_id="MOB-CLEARTEXT-TRUE",
                    severity="high",
                    cvss_score=7.4,
                    cwe_id="CWE-319",
                    owasp_category="MASVS-NETWORK-1",
                    confidence="high",
                    remediation_summary="Set `android:usesCleartextTraffic=\"false\"` and configure network_security_config.xml.",
                    locations=[AffectedLocation(file_path=rel)],
                )
            )
        else:
            checks_passed += 1

        if 'android:allowBackup="true"' in txt:
            checks_failed += 1
            findings.append(
                NormalizedFinding(
                    title="Android Application Backup Enabled (allowBackup=true)",
                    description=f"{rel} permits ADB backup of app data.",
                    category="configuration",
                    module="mobile",
                    scanner_name="builtin-mobile",
                    rule_id="MOB-ALLOW-BACKUP",
                    severity="medium",
                    cwe_id="CWE-530",
                    owasp_category="MASVS-STORAGE-1",
                    confidence="high",
                    remediation_summary="Set `android:allowBackup=\"false\"` unless encrypted backup rules are strictly configured.",
                    locations=[AffectedLocation(file_path=rel)],
                )
            )
        else:
            checks_passed += 1

        if 'android:debuggable="true"' in txt:
            checks_failed += 1
            findings.append(
                NormalizedFinding(
                    title="Android Debuggable Flag Enabled",
                    description=f"{rel} sets `android:debuggable=\"true\"`.",
                    category="configuration",
                    module="mobile",
                    scanner_name="builtin-mobile",
                    rule_id="MOB-DEBUGGABLE-TRUE",
                    severity="high",
                    cwe_id="CWE-489",
                    owasp_category="MASVS-CODE-2",
                    confidence="high",
                    remediation_summary="Remove `android:debuggable=\"true\"` from AndroidManifest.xml.",
                    locations=[AffectedLocation(file_path=rel)],
                )
            )

        if re.search(r"<(?:activity|service|receiver)[^>]*android:exported=\"true\"(?![^>]*android:permission=)", txt):
            checks_failed += 1
            findings.append(
                NormalizedFinding(
                    title="Exported Android Component Without Caller Permission",
                    description=f"{rel} exports an activity/service/receiver without requiring a caller permission.",
                    category="auth_authz",
                    module="mobile",
                    scanner_name="builtin-mobile",
                    rule_id="MOB-EXPORTED-COMPONENT",
                    severity="medium",
                    cwe_id="CWE-926",
                    owasp_category="MASVS-PLATFORM-1",
                    confidence="medium",
                    remediation_summary="Set `android:exported=\"false\"` or enforce `android:permission` and validate intents.",
                    locations=[AffectedLocation(file_path=rel)],
                )
            )

    # 3. Flutter / Dart static rules
    for df in dart_files:
        rel = str(df.relative_to(target_path))
        txt = df.read_text(encoding="utf-8", errors="ignore")
        if re.search(r"SharedPreferences.*\b(?:token|password|secret|jwt|pin)\b", txt, re.IGNORECASE):
            checks_failed += 1
            findings.append(
                NormalizedFinding(
                    title="Potential Sensitive Token Stored in Unencrypted SharedPreferences (Flutter)",
                    description=f"{rel} appears to persist sensitive credentials/tokens in SharedPreferences.",
                    category="source_code",
                    module="mobile",
                    scanner_name="builtin-mobile",
                    rule_id="MOB-FLUTTER-SHAREDPREFS",
                    severity="high",
                    cwe_id="CWE-312",
                    owasp_category="MASVS-STORAGE-1",
                    confidence="medium",
                    remediation_summary="Use `flutter_secure_storage` (Keystore / Keychain) for tokens and secrets.",
                    locations=[AffectedLocation(file_path=rel)],
                )
            )
        if re.search(r"http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2)", txt):
            checks_failed += 1
            findings.append(
                NormalizedFinding(
                    title="Hardcoded Cleartext HTTP Endpoint in Flutter/Dart Code",
                    description=f"{rel} references a non-localhost `http://` URL.",
                    category="configuration",
                    module="mobile",
                    scanner_name="builtin-mobile",
                    rule_id="MOB-FLUTTER-HTTP",
                    severity="medium",
                    cwe_id="CWE-319",
                    owasp_category="MASVS-NETWORK-1",
                    confidence="medium",
                    remediation_summary="Switch API endpoints to HTTPS.",
                    locations=[AffectedLocation(file_path=rel)],
                )
            )

    return ScannerExecutionResult(
        scanner_name="builtin-mobile",
        module_name="mobile",
        status="completed",
        scanner_version="1.0.0",
        duration_ms=int((time.monotonic() - t0) * 1000),
        checks_applicable=max(1, checks_passed + checks_failed),
        checks_passed=checks_passed,
        checks_failed=checks_failed,
        findings=findings,
    )


def inspect_pe_headers(binary_path: Path) -> dict[str, Any]:
    """Static pure-Python PE/COFF security header parser (never executes binary)."""
    data = binary_path.read_bytes()
    if len(data) < 64 or data[:2] != b"MZ":
        return {"is_pe": False, "size_bytes": len(data)}
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        return {"is_pe": False, "size_bytes": len(data)}

    machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
    opt_magic = struct.unpack_from("<H", data, pe_offset + 24)[0] if pe_offset + 26 <= len(data) else 0
    dll_chars = 0
    has_security_dir = False
    if opt_magic == 0x10B and pe_offset + 24 + 96 <= len(data):  # PE32
        dll_chars = struct.unpack_from("<H", data, pe_offset + 24 + 70)[0]
        sec_rva, sec_size = struct.unpack_from("<II", data, pe_offset + 24 + 128)
        has_security_dir = sec_size > 0
    elif opt_magic == 0x20B and pe_offset + 24 + 112 <= len(data):  # PE32+
        dll_chars = struct.unpack_from("<H", data, pe_offset + 24 + 70)[0]
        sec_rva, sec_size = struct.unpack_from("<II", data, pe_offset + 24 + 144)
        has_security_dir = sec_size > 0

    return {
        "is_pe": True,
        "size_bytes": len(data),
        "machine": hex(machine),
        "aslr_enabled": bool(dll_chars & 0x0040),
        "dep_nx_enabled": bool(dll_chars & 0x0100),
        "cfg_enabled": bool(dll_chars & 0x4000),
        "has_authenticode_table": has_security_dir,
    }


def run_windows_binary_static_scan(target_path: Path, exclusions: list[str] | None = None) -> ScannerExecutionResult:
    """Static security checks for Windows EXE/MSI files without ever executing them."""
    t0 = time.monotonic()
    excl = set(DEFAULT_EXCLUDED_DIRS) | set(exclusions or [])
    binaries = [
        p
        for p in target_path.rglob("*")
        if p.is_file() and p.suffix.lower() in (".exe", ".msi") and not any(part in excl for part in p.parts)
    ]
    if not binaries:
        return ScannerExecutionResult(
            scanner_name="builtin-windows-static",
            module_name="windows",
            status="skipped",
            scanner_version="1.0.0",
            error_message="No Windows .exe or .msi files found.",
        )

    findings: list[NormalizedFinding] = []
    checks_passed = 0
    checks_failed = 0

    for bin_path in binaries[:20]:
        rel = str(bin_path.relative_to(target_path))
        if bin_path.suffix.lower() == ".exe":
            pe = inspect_pe_headers(bin_path)
            if pe.get("is_pe"):
                if not pe.get("aslr_enabled"):
                    checks_failed += 1
                    findings.append(
                        NormalizedFinding(
                            title=f"Windows Executable Missing ASLR (DYNAMIC_BASE): {bin_path.name}",
                            description=f"PE header in {rel} lacks IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.",
                            category="configuration",
                            module="windows",
                            scanner_name="builtin-windows-static",
                            rule_id="WIN-PE-NO-ASLR",
                            severity="medium",
                            cwe_id="CWE-119",
                            confidence="high",
                            remediation_summary="Compile/link with `/DYNAMICBASE` enabled.",
                            locations=[AffectedLocation(file_path=rel)],
                        )
                    )
                else:
                    checks_passed += 1

                if not pe.get("dep_nx_enabled"):
                    checks_failed += 1
                    findings.append(
                        NormalizedFinding(
                            title=f"Windows Executable Missing DEP/NX (NX_COMPAT): {bin_path.name}",
                            description=f"PE header in {rel} lacks IMAGE_DLLCHARACTERISTICS_NX_COMPAT.",
                            category="configuration",
                            module="windows",
                            scanner_name="builtin-windows-static",
                            rule_id="WIN-PE-NO-DEP",
                            severity="medium",
                            cwe_id="CWE-119",
                            confidence="high",
                            remediation_summary="Compile/link with `/NXCOMPAT` enabled.",
                            locations=[AffectedLocation(file_path=rel)],
                        )
                    )
                else:
                    checks_passed += 1

                if not pe.get("has_authenticode_table"):
                    checks_failed += 1
                    findings.append(
                        NormalizedFinding(
                            title=f"Unsigned Windows Binary (No Authenticode Certificate Table): {bin_path.name}",
                            description=f"{rel} does not contain an embedded Authenticode digital signature.",
                            category="configuration",
                            module="windows",
                            scanner_name="builtin-windows-static",
                            rule_id="WIN-UNSIGNED-BINARY",
                            severity="medium",
                            cwe_id="CWE-345",
                            confidence="high",
                            remediation_summary="Sign release executables and MSI installers with a trusted code-signing certificate.",
                            locations=[AffectedLocation(file_path=rel)],
                        )
                    )
                else:
                    checks_passed += 1

        # Safe bounded string inspection (first 4MB)
        raw_chunk = bin_path.read_bytes()[: 4 * 1024 * 1024]
        strings = _extract_utf16_ascii_strings(raw_chunk)
        for s in strings:
            if re.search(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b|\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b", s):
                checks_failed += 1
                findings.append(
                    NormalizedFinding(
                        title=f"Embedded Hardcoded Secret Found Inside Windows Binary: {bin_path.name}",
                        description=f"Static string extraction found a credential pattern inside {rel}.",
                        category="secret",
                        module="windows",
                        scanner_name="builtin-windows-static",
                        rule_id="WIN-BIN-SECRET",
                        severity="critical",
                        cwe_id="CWE-798",
                        confidence="high",
                        remediation_summary="Remove embedded credentials from desktop binary and load per-user tokens securely via Windows DPAPI.",
                        locations=[AffectedLocation(file_path=rel)],
                        evidence_redacted=redact_secrets(s[:200]),
                        evidence_type="binary_metadata",
                    )
                )
                break

    return ScannerExecutionResult(
        scanner_name="builtin-windows-static",
        module_name="windows",
        status="completed",
        scanner_version="1.0.0",
        duration_ms=int((time.monotonic() - t0) * 1000),
        checks_applicable=max(1, checks_passed + checks_failed),
        checks_passed=checks_passed,
        checks_failed=checks_failed,
        findings=findings,
    )
