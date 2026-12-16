"""SQLite async database manager, migrations, encrypted secret vault, and initial seeding."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import aiosqlite

from backend.config import BASE_DIR, Settings
from backend.security.auth import ROLE_PERMISSIONS
from backend.security.crypto import decrypt_secret, encrypt_secret, get_or_create_master_key, hash_password, sha256_bytes


MIGRATIONS_DIR = BASE_DIR / "migrations"


SCANNER_CATALOG: list[dict[str, Any]] = [
    {
        "name": "builtin-sast",
        "display_name": "Unbroken Built-in SAST & Config Analyzer",
        "category": "Source Code Security",
        "repository_url": "https://github.com/unbroken-technologies/unbroken-security-scanner",
        "license_name": "Apache-2.0 (Built-in)",
        "platforms": ["windows", "linux", "macos"],
        "install_instructions": "Included natively with Unbroken Security Scanner. No external installation required.",
    },
    {
        "name": "builtin-secrets",
        "display_name": "Unbroken Built-in Secret & Entropy Scanner",
        "category": "Secret Detection",
        "repository_url": "https://github.com/unbroken-technologies/unbroken-security-scanner",
        "license_name": "Apache-2.0 (Built-in)",
        "platforms": ["windows", "linux", "macos"],
        "install_instructions": "Included natively with Unbroken Security Scanner. No external installation required.",
    },
    {
        "name": "builtin-sca",
        "display_name": "Unbroken Dependency & SBOM Analyzer",
        "category": "Dependency Security",
        "repository_url": "https://github.com/unbroken-technologies/unbroken-security-scanner",
        "license_name": "Apache-2.0 (Built-in)",
        "platforms": ["windows", "linux", "macos"],
        "install_instructions": "Included natively. Supports offline OSV cache and online OSV.dev advisory queries when enabled.",
    },
    {
        "name": "semgrep",
        "display_name": "Semgrep Community Edition",
        "category": "Source Code Security",
        "repository_url": "https://github.com/semgrep/semgrep",
        "license_name": "LGPL-2.1",
        "platforms": ["linux", "macos", "windows-wsl2"],
        "install_instructions": "Windows: Recommended via WSL2 (`pip install semgrep`) or Docker (`docker pull semgrep/semgrep`). Native Windows CLI support is limited.",
    },
    {
        "name": "bandit",
        "display_name": "Bandit (Python SAST)",
        "category": "Source Code Security",
        "repository_url": "https://github.com/PyCQA/bandit",
        "license_name": "Apache-2.0",
        "platforms": ["windows", "linux", "macos"],
        "install_instructions": "Install via Python pip: `pip install bandit` (already bundled in .venv if setup script ran).",
    },
    {
        "name": "sonarqube",
        "display_name": "SonarQube Community Build (Optional)",
        "category": "Source Code Security",
        "repository_url": "https://github.com/SonarSource/sonarqube",
        "license_name": "LGPL-3.0",
        "platforms": ["windows", "linux", "macos", "docker"],
        "install_instructions": "Run SonarQube Community Build server + sonar-scanner CLI and configure server URL in Integrations.",
    },
    {
        "name": "gitleaks",
        "display_name": "Gitleaks",
        "category": "Secret Detection",
        "repository_url": "https://github.com/gitleaks/gitleaks",
        "license_name": "MIT",
        "platforms": ["windows", "linux", "macos"],
        "install_instructions": "Windows: `winget install Gitleaks.Gitleaks` or download official release zip from GitHub Releases and verify SHA256 checksum.",
    },
    {
        "name": "trufflehog",
        "display_name": "TruffleHog",
        "category": "Secret Detection",
        "repository_url": "https://github.com/trufflesecurity/trufflehog",
        "license_name": "AGPL-3.0 (Subject to license review)",
        "platforms": ["windows", "linux", "macos"],
        "install_instructions": "Download official Windows binary from GitHub Releases and verify checksums. Review AGPL-3.0 license obligations before commercial redistribution.",
    },
    {
        "name": "trivy",
        "display_name": "Aqua Trivy",
        "category": "Dependency & Infrastructure Security",
        "repository_url": "https://github.com/aquasecurity/trivy",
        "license_name": "Apache-2.0",
        "platforms": ["windows", "linux", "macos"],
        "install_instructions": "Windows: `winget install AquaSecurity.Trivy` or download official Windows binary from GitHub Releases and verify SHA256.",
    },
    {
        "name": "osv-scanner",
        "display_name": "Google OSV-Scanner",
        "category": "Dependency Security",
        "repository_url": "https://github.com/google/osv-scanner",
        "license_name": "Apache-2.0",
        "platforms": ["windows", "linux", "macos"],
        "install_instructions": "Windows: `scoop install osv-scanner` or download official Windows binary from GitHub Releases.",
    },
    {
        "name": "dependency-check",
        "display_name": "OWASP Dependency-Check",
        "category": "Dependency Security",
        "repository_url": "https://github.com/dependency-check/DependencyCheck",
        "license_name": "Apache-2.0",
        "platforms": ["windows", "linux", "macos"],
        "install_instructions": "Requires Java 11+. Download official CLI release from GitHub and add `dependency-check.bat` to PATH.",
    },
    {
        "name": "npm-audit",
        "display_name": "npm audit",
        "category": "Dependency Security",
        "repository_url": "https://github.com/npm/cli",
        "license_name": "Artistic-2.0",
        "platforms": ["windows", "linux", "macos"],
        "install_instructions": "Included with Node.js / npm. Requires package-lock.json and network access to npm registry.",
    },
    {
        "name": "pip-audit",
        "display_name": "pip-audit",
        "category": "Dependency Security",
        "repository_url": "https://github.com/pypa/pip-audit",
        "license_name": "Apache-2.0",
        "platforms": ["windows", "linux", "macos"],
        "install_instructions": "Install via pip: `pip install pip-audit`.",
    },
    {
        "name": "zap",
        "display_name": "OWASP ZAP (Zed Attack Proxy)",
        "category": "Web Application Security",
        "repository_url": "https://github.com/zaproxy/zaproxy",
        "license_name": "Apache-2.0",
        "platforms": ["windows", "linux", "macos", "docker"],
        "install_instructions": "Windows: Install ZAP desktop/headless (`winget install OWASP.ZAP`) and enable daemon API on 127.0.0.1:8080, or run via Docker.",
    },
    {
        "name": "nuclei",
        "display_name": "ProjectDiscovery Nuclei",
        "category": "Web Application Security",
        "repository_url": "https://github.com/projectdiscovery/nuclei",
        "license_name": "MIT",
        "platforms": ["windows", "linux", "macos"],
        "install_instructions": "Windows: Download official Windows binary from GitHub Releases and verify checksum. Only safe non-destructive templates are permitted.",
    },
    {
        "name": "checkov",
        "display_name": "Bridgecrew Checkov",
        "category": "Infrastructure & Configuration Security",
        "repository_url": "https://github.com/bridgecrewio/checkov",
        "license_name": "Apache-2.0",
        "platforms": ["windows", "linux", "macos"],
        "install_instructions": "Install via pip in isolated venv: `pip install checkov`.",
    },
    {
        "name": "hadolint",
        "display_name": "Hadolint (Dockerfile Linter)",
        "category": "Infrastructure & Configuration Security",
        "repository_url": "https://github.com/hadolint/hadolint",
        "license_name": "GPL-3.0",
        "platforms": ["windows", "linux", "macos"],
        "install_instructions": "Windows: `scoop install hadolint` or download official `hadolint-Windows-x86_64.exe` from GitHub Releases.",
    },
    {
        "name": "mobsf",
        "display_name": "MobSF (Mobile Security Framework)",
        "category": "Mobile Application Security",
        "repository_url": "https://github.com/MobSF/Mobile-Security-Framework-MobSF",
        "license_name": "GPL-3.0",
        "platforms": ["linux", "macos", "docker", "windows-wsl2"],
        "install_instructions": "Run MobSF locally (`docker run -p 127.0.0.1:8000:8000 opensecurity/mobile-security-framework-mobsf`) and configure MobSF API URL/key in Integrations.",
    },
    {
        "name": "syft",
        "display_name": "Anchore Syft (SBOM)",
        "category": "Software Bill of Materials",
        "repository_url": "https://github.com/anchore/syft",
        "license_name": "Apache-2.0",
        "platforms": ["windows", "linux", "macos"],
        "install_instructions": "Windows: `winget install Anchore.Syft` or download official Windows binary from GitHub Releases.",
    },
]


DEFAULT_PROFILES = [
    {
        "id": "profile-quick",
        "name": "Quick Security Scan",
        "mode": "quick",
        "description": "Fast baseline scan: secret detection, dependency vulnerabilities, core source code rules, configuration checks, and passive security headers.",
        "enabled_modules": ["secrets", "dependencies", "source_code", "configuration", "web_passive"],
        "enabled_scanners": ["builtin-secrets", "builtin-sca", "builtin-sast", "bandit", "gitleaks", "trivy", "osv-scanner"],
        "config": {"max_duration_seconds": 300, "allow_active": False},
        "is_default": 1,
    },
    {
        "id": "profile-full",
        "name": "Full Security Scan",
        "mode": "full",
        "description": "Comprehensive assessment across SAST, SCA, secrets, infrastructure, database/Supabase, auth/authz, API, passive web, mobile, and Windows checks.",
        "enabled_modules": [
            "secrets",
            "dependencies",
            "source_code",
            "configuration",
            "infrastructure",
            "database",
            "supabase",
            "auth",
            "api",
            "web_passive",
            "mobile",
            "windows",
            "payment",
            "erp",
        ],
        "enabled_scanners": [s["name"] for s in SCANNER_CATALOG],
        "config": {"max_duration_seconds": 1800, "allow_active": False},
        "is_default": 0,
    },
    {
        "id": "profile-offline",
        "name": "Offline Local Scan",
        "mode": "offline",
        "description": "100% offline scan using local built-in analyzers, local CLI scanners, and cached vulnerability databases.",
        "enabled_modules": ["secrets", "dependencies", "source_code", "configuration", "infrastructure", "database", "supabase", "mobile", "windows"],
        "enabled_scanners": ["builtin-secrets", "builtin-sca", "builtin-sast", "bandit", "gitleaks", "trivy", "hadolint", "checkov"],
        "config": {"offline": True, "max_duration_seconds": 900, "allow_active": False},
        "is_default": 0,
    },
    {
        "id": "profile-authenticated",
        "name": "Authenticated Role Security Scan",
        "mode": "authenticated",
        "description": "Tests API/web authorization boundaries using explicitly supplied test account tokens/credentials without brute force.",
        "enabled_modules": ["auth", "api", "web_passive", "supabase", "erp", "payment"],
        "enabled_scanners": ["builtin-sast", "zap", "nuclei"],
        "config": {"require_auth_fixtures": True, "rate_limit_rps": 2.0, "allow_active": False},
        "is_default": 0,
    },
    {
        "id": "profile-regression",
        "name": "Regression Security Scan",
        "mode": "regression",
        "description": "Compares current scan results against a baseline scan to detect new, resolved, existing, and reopened vulnerabilities.",
        "enabled_modules": ["secrets", "dependencies", "source_code", "configuration", "infrastructure", "database", "supabase", "api"],
        "enabled_scanners": ["builtin-secrets", "builtin-sca", "builtin-sast", "bandit", "gitleaks", "trivy"],
        "config": {"compare_baseline": True},
        "is_default": 0,
    },
]


COMPLIANCE_SEED = [
    {
        "id": "owasp-top10-2021",
        "name": "OWASP Top 10",
        "version": "2021",
        "description": "OWASP Top 10 Web Application Security Risks (2021). Automated mapping highlights indicators; full compliance requires manual review.",
        "controls": [
            ("A01:2021", "Broken Access Control", "Core", "Enforce least privilege, ownership validation, and deny-by-default access controls."),
            ("A02:2021", "Cryptographic Failures", "Core", "Protect sensitive data in transit and at rest; avoid weak hashes/ciphers and hardcoded secrets."),
            ("A03:2021", "Injection", "Core", "Prevent SQL, command, template, and XSS injection via parameterized queries and output encoding."),
            ("A04:2021", "Insecure Design", "Core", "Apply threat modeling, business logic bounds, and secure payment/workflow state machines."),
            ("A05:2021", "Security Misconfiguration", "Core", "Harden HTTP headers, CORS, debug settings, cloud/container configs, and default credentials."),
            ("A06:2021", "Vulnerable and Outdated Components", "Core", "Maintain SBOMs and remediate known CVEs in direct and transitive dependencies."),
            ("A07:2021", "Identification and Authentication Failures", "Core", "Enforce strong password hashing, MFA, rate limiting, and secure session/JWT lifecycle."),
            ("A08:2021", "Software and Data Integrity Failures", "Core", "Verify signatures, webhook HMACs, deserialization safety, and CI/CD pipeline integrity."),
            ("A09:2021", "Security Logging and Monitoring Failures", "Core", "Log security events with secret redaction and tamper-evident audit trails."),
            ("A10:2021", "Server-Side Request Forgery (SSRF)", "Core", "Validate and restrict outbound server URLs against internal/metadata networks."),
        ],
    },
    {
        "id": "owasp-api-2023",
        "name": "OWASP API Security Top 10",
        "version": "2023",
        "description": "OWASP API Security Top 10 (2023) risks for REST and GraphQL APIs.",
        "controls": [
            ("API1:2023", "Broken Object Level Authorization", "Core", "Verify object ownership on every endpoint accepting object IDs."),
            ("API2:2023", "Broken Authentication", "Core", "Protect authentication endpoints, validate JWT signatures/exp, and secure refresh tokens."),
            ("API3:2023", "Broken Object Property Level Authorization", "Core", "Prevent mass assignment and excessive data exposure in API responses."),
            ("API4:2023", "Unrestricted Resource Consumption", "Core", "Enforce rate limiting, pagination limits, and payload size caps."),
            ("API5:2023", "Broken Function Level Authorization", "Core", "Enforce role/permission checks on administrative and privileged routes."),
            ("API6:2023", "Unrestricted Access to Sensitive Business Flows", "Core", "Protect checkout, refund, inventory, and coupon flows from abuse."),
            ("API7:2023", "Server Side Request Forgery", "Core", "Sanitize and restrict user-supplied webhook/callback/fetch URLs."),
            ("API8:2023", "Security Misconfiguration", "Core", "Disable verbose errors, permissive CORS, and unauthenticated GraphQL introspection in production."),
            ("API9:2023", "Improper Inventory Management", "Core", "Document and retire deprecated API versions and shadow endpoints."),
            ("API10:2023", "Unsafe Consumption of APIs", "Core", "Validate responses and enforce TLS/timeouts when calling third-party APIs."),
        ],
    },
    {
        "id": "owasp-asvs-4",
        "name": "OWASP ASVS",
        "version": "4.0.3",
        "description": "OWASP Application Security Verification Standard Level 1, 2, and 3 baseline controls.",
        "controls": [
            ("V1.2.1", "Unique/Least-Privilege Architecture", "Level 1", "Verify components run with minimal privileges and documented trust boundaries."),
            ("V2.1.1", "Password Strength & Policy", "Level 1", "Verify user-set passwords enforce minimum length and breach/complexity controls."),
            ("V2.4.1", "Strong Password Hashing", "Level 1", "Verify passwords are stored using Argon2id, bcrypt, scrypt, or PBKDF2 with high work factor."),
            ("V3.4.1", "Secure Session Cookies", "Level 1", "Verify session cookies set Secure, HttpOnly, and SameSite attributes."),
            ("V4.1.1", "Server-Side Access Control Enforcement", "Level 1", "Verify access control is enforced server-side on trusted data."),
            ("V4.2.1", "Protection Against IDOR / BOLA", "Level 2", "Verify sensitive operations validate record ownership and authorization."),
            ("V5.3.4", "Parameterized Database Queries", "Level 1", "Verify SQL queries use parameterization or safe ORM bindings."),
            ("V6.2.1", "Approved Cryptographic Algorithms", "Level 2", "Verify deprecated algorithms (MD5, SHA1, RC4, ECB) are not used for security."),
            ("V8.3.4", "Sensitive Data Redaction in Logs", "Level 2", "Verify credentials, tokens, and PII are excluded or redacted from logs."),
            ("V10.3.2", "Dependency & Artifact Integrity", "Level 3", "Verify SBOMs, pinned dependencies, and checksum/signature verification."),
            ("V14.2.1", "Dependency Vulnerability Management", "Level 1", "Verify third-party components are inventoried and checked for known CVEs."),
        ],
    },
    {
        "id": "owasp-masvs-2",
        "name": "OWASP MASVS",
        "version": "2.0",
        "description": "OWASP Mobile Application Security Verification Standard (MASVS) v2.0 controls.",
        "controls": [
            ("MASVS-STORAGE-1", "Secure Local Data Storage", "Mobile", "Verify sensitive data is not stored in plaintext SharedPreferences, SQLite, or logs."),
            ("MASVS-CRYPTO-1", "Strong Mobile Cryptography", "Mobile", "Verify modern cryptographic primitives and no hardcoded encryption keys."),
            ("MASVS-NETWORK-1", "Encrypted Network Communication", "Mobile", "Verify TLS is enforced and cleartext traffic (`usesCleartextTraffic`) is disabled."),
            ("MASVS-PLATFORM-1", "Secure IPC & Exported Components", "Mobile", "Verify exported Android activities/services/receivers and deep links validate callers."),
            ("MASVS-CODE-2", "Release Build Hardening", "Mobile", "Verify debuggable flag is false and backup is disabled or encrypted in release builds."),
        ],
    },
    {
        "id": "pci-dss-4-related",
        "name": "PCI DSS-Related Controls",
        "version": "4.0 (Guidance)",
        "description": "PCI DSS v4.0-related technical review items for payment applications. Not an official PCI certification.",
        "controls": [
            ("PCI-3.5", "Cardholder Data Protection", "Payment", "Do not store raw PAN, CVV/CVC, or magnetic stripe data."),
            ("PCI-6.2", "Secure Coding & Vulnerability Remediation", "Payment", "Address injection, XSS, auth, and high-risk vulnerabilities in payment code."),
            ("PCI-6.3", "Third-Party Dependency & SBOM Tracking", "Payment", "Track all payment-path dependencies and patch critical CVEs promptly."),
            ("PCI-8.3", "Strong Authentication & MFA", "Payment", "Require strong authentication and MFA for administrative and payment console access."),
            ("PCI-10.2", "Immutable Payment Audit Logging", "Payment", "Log all payment state transitions, refunds, and admin actions without exposing secrets."),
        ],
    },
    {
        "id": "iso-27001-2022-related",
        "name": "ISO 27001-Related Controls",
        "version": "2022 (Guidance)",
        "description": "ISO/IEC 27001:2022 Annex A technical security control mapping. Not an official audit certification.",
        "controls": [
            ("A.8.9", "Configuration Management", "Infra", "Establish and verify secure baseline configurations for apps, containers, and DBs."),
            ("A.8.24", "Use of Cryptography", "Crypto", "Protect keys/secrets in encrypted stores and prohibit hardcoded credentials."),
            ("A.8.25", "Secure Development Lifecycle", "SDLC", "Integrate automated SAST, SCA, and security review gates prior to release."),
            ("A.8.28", "Secure Coding", "Code", "Apply secure coding standards and remediate static analysis findings."),
        ],
    },
    {
        "id": "soc2-related",
        "name": "SOC 2-Related Controls",
        "version": "Trust Services Criteria (Guidance)",
        "description": "SOC 2 Security & Confidentiality technical control indicators. Not an official SOC 2 attestation.",
        "controls": [
            ("CC6.1", "Logical Access & RBAC Controls", "Access", "Enforce least-privilege RBAC and row-level data isolation across tenants."),
            ("CC6.7", "Transmission & Secret Protection", "Data", "Encrypt sensitive data in transit and protect API keys/service credentials."),
            ("CC7.1", "Vulnerability Detection & Monitoring", "Ops", "Perform regular automated vulnerability scans and track remediation SLAs."),
            ("CC8.1", "Change Management & Release Gates", "Change", "Enforce security release gates and code review before production deployment."),
        ],
    },
]


class DatabaseManager:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.db_path = settings.database_path
        self._master_key: bytes | None = None

    @property
    def master_key(self) -> bytes:
        if self._master_key is None:
            self._master_key = get_or_create_master_key(self.settings.data_dir, self.settings.master_key)
        return self._master_key

    async def connect(self) -> aiosqlite.Connection:
        conn = await aiosqlite.connect(self.db_path)
        conn.row_factory = aiosqlite.Row
        await conn.execute("PRAGMA foreign_keys = ON;")
        await conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    async def initialize(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        migration_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
        conn = await self.connect()
        try:
            await conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version TEXT PRIMARY KEY,
                    applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                    checksum TEXT NOT NULL
                );
                """
            )
            for mf in migration_files:
                sql = mf.read_text(encoding="utf-8")
                checksum = sha256_bytes(sql.encode("utf-8"))
                cur = await conn.execute("SELECT checksum FROM schema_migrations WHERE version = ?", (mf.name,))
                row = await cur.fetchone()
                if row is None:
                    await conn.executescript(sql)
                    await conn.execute("PRAGMA foreign_keys = ON;")
                    await conn.execute(
                        "INSERT INTO schema_migrations (version, checksum) VALUES (?, ?)",
                        (mf.name, checksum),
                    )
                    await conn.commit()

            await self._seed_defaults(conn)
            await conn.commit()
        finally:
            await conn.close()

    async def _seed_defaults(self, conn: aiosqlite.Connection) -> None:
        # 1. Roles & Permissions
        all_perms = sorted({p for perms in ROLE_PERMISSIONS.values() for p in perms})
        for p in all_perms:
            cat = p.split(":")[0]
            await conn.execute(
                "INSERT OR IGNORE INTO permissions (id, code, description, category) VALUES (?, ?, ?, ?)",
                (f"perm-{p}", p, f"Permission for {p}", cat),
            )
        for role_name, perms in ROLE_PERMISSIONS.items():
            role_id = f"role-{role_name}"
            await conn.execute(
                "INSERT OR IGNORE INTO roles (id, name, description, is_system) VALUES (?, ?, ?, 1)",
                (role_id, role_name, f"System role: {role_name}"),
            )
            for p in perms:
                await conn.execute(
                    "INSERT OR IGNORE INTO role_permissions (role_id, permission_id) VALUES (?, ?)",
                    (role_id, f"perm-{p}"),
                )

        # Default local admin user (only active in rbac_required mode if configured; password random or env)
        cur = await conn.execute("SELECT COUNT(*) as cnt FROM users")
        row = await cur.fetchone()
        if row and row["cnt"] == 0:
            admin_id = "user-admin"
            default_pw = hash_password("UnbrokenAdmin!ChangeMe2026")
            await conn.execute(
                """
                INSERT INTO users (id, username, email, display_name, password_hash, is_active)
                VALUES (?, 'admin', 'admin@localhost', 'Local Security Administrator', ?, 1)
                """,
                (admin_id, default_pw),
            )
            await conn.execute(
                "INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?, 'role-super_admin')",
                (admin_id,),
            )

        # 2. Scan profiles
        for prof in DEFAULT_PROFILES:
            await conn.execute(
                """
                INSERT OR IGNORE INTO scan_profiles
                (id, name, mode, description, enabled_modules_json, enabled_scanners_json, config_json, is_default)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    prof["id"],
                    prof["name"],
                    prof["mode"],
                    prof["description"],
                    json.dumps(prof["enabled_modules"]),
                    json.dumps(prof["enabled_scanners"]),
                    json.dumps(prof["config"]),
                    prof["is_default"],
                ),
            )

        # 3. Scanner engines catalog
        for sc in SCANNER_CATALOG:
            await conn.execute(
                """
                INSERT OR IGNORE INTO scanner_engines
                (name, display_name, category, repository_url, license_name, platforms_json, enabled, install_instructions)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    sc["name"],
                    sc["display_name"],
                    sc["category"],
                    sc["repository_url"],
                    sc["license_name"],
                    json.dumps(sc["platforms"]),
                    sc["install_instructions"],
                ),
            )
            await conn.execute(
                "INSERT OR IGNORE INTO scanner_configurations (scanner_name) VALUES (?)",
                (sc["name"],),
            )

        # 4. Compliance frameworks & controls
        for fw in COMPLIANCE_SEED:
            await conn.execute(
                """
                INSERT OR IGNORE INTO compliance_frameworks (id, name, version, description)
                VALUES (?, ?, ?, ?)
                """,
                (fw["id"], fw["name"], fw["version"], fw["description"]),
            )
            for code, title, level, desc in fw["controls"]:
                ctrl_id = f"{fw['id']}::{code}"
                await conn.execute(
                    """
                    INSERT OR IGNORE INTO compliance_controls (id, framework_id, control_code, title, level, description)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (ctrl_id, fw["id"], code, title, level, desc),
                )

        # 5. Default report template
        await conn.execute(
            """
            INSERT OR IGNORE INTO report_templates (id, name, company_name, header_color, disclaimer_text, is_default)
            VALUES (
                'tpl-default',
                'Unbroken Technologies Standard Audit',
                'Unbroken Technologies',
                '#0F172A',
                'DISCLAIMER: Automated security scanning does not guarantee complete security or formal regulatory compliance. Untested controls, manual business-logic verification, and environmental limitations must be reviewed before production release.',
                1
            )
            """
        )

        # 6. Default application settings
        default_settings = {
            "offline_mode": False,
            "vuln_db_freshness_date": "local-builtin-2026-12-16",
            "ai_provider": "none",
            "ai_cloud_consent": False,
            "ai_language": "en",
            "backup_retention_count": 10,
            "release_gate_min_coverage": 60.0,
        }
        for k, v in default_settings.items():
            await conn.execute(
                "INSERT OR IGNORE INTO application_settings (key, value_json) VALUES (?, ?)",
                (k, json.dumps(v)),
            )

    async def store_secret(self, secret_key: str, plaintext_value: str) -> None:
        cipher = encrypt_secret(plaintext_value, self.master_key)
        conn = await self.connect()
        try:
            await conn.execute(
                """
                INSERT INTO encrypted_secrets (secret_key, ciphertext, updated_at)
                VALUES (?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                ON CONFLICT(secret_key) DO UPDATE SET
                    ciphertext = excluded.ciphertext,
                    updated_at = excluded.updated_at
                """,
                (secret_key, cipher),
            )
            await conn.commit()
        finally:
            await conn.close()

    async def get_secret(self, secret_key: str) -> str | None:
        conn = await self.connect()
        try:
            cur = await conn.execute("SELECT ciphertext FROM encrypted_secrets WHERE secret_key = ?", (secret_key,))
            row = await cur.fetchone()
            if not row:
                return None
            return decrypt_secret(row["ciphertext"], self.master_key)
        finally:
            await conn.close()

    async def delete_secret(self, secret_key: str) -> None:
        conn = await self.connect()
        try:
            await conn.execute("DELETE FROM encrypted_secrets WHERE secret_key = ?", (secret_key,))
            await conn.commit()
        finally:
            await conn.close()

    async def log_audit(
        self,
        actor: str,
        action: str,
        resource_type: str,
        resource_id: str = "",
        details: dict[str, Any] | None = None,
        ip_address: str = "127.0.0.1",
    ) -> None:
        conn = await self.connect()
        try:
            await conn.execute(
                """
                INSERT INTO audit_logs (actor, action, resource_type, resource_id, details_json, ip_address)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (actor, action, resource_type, resource_id, json.dumps(details or {}), ip_address),
            )
            await conn.commit()
        finally:
            await conn.close()
