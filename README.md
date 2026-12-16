# Unbroken Security Scanner

**Developed by Unbroken Technologies**

Unbroken Security Scanner is an open-source-first, local-first, all-in-one software security testing, vulnerability assessment, and security audit platform built for Windows 10 and Windows 11 (and extensible to Linux and macOS).

## Core Principles

- **Zero Mandatory Paid Services**: No paid subscriptions, paid AI APIs, paid scanners, or cloud hosting required.
- **Offline-Compatible**: Built-in SAST, Secret Scanner, Dependency/SBOM Analyzer, Supabase SQL Audit, API Spec Audit, Mobile APK/Flutter Static Analyzer, and Windows PE Static Analyzer run 100% locally.
- **Transparent Security Scoring**: Skipped, untested, and unsupported checks are never counted as passed. Numerical scores are never presented as a guarantee of security or official compliance certification.
- **Security-First Design**: Localhost-bound API by default (`127.0.0.1:8742`), Fernet-encrypted secret storage, PBKDF2-HMAC-SHA256 password hashing, Zip Slip/decompression-bomb protection, SSRF protection, automatic secret redaction, and explicit approval required before modifying files or sending data to cloud AI providers.

## Key Capabilities

- **12 Project Import Methods**: Public/private GitHub repositories (with branch & commit tracking), local folders (read-only by default), ZIP archives, live/localhost URLs, OpenAPI/Swagger specs, Postman collections, Android APKs, database connections, Docker image references, and Windows EXE/MSI binaries (static analysis only).
- **Open-Source Scanner Integrations**: Modular adapters for Bandit, Semgrep CE, SonarQube Community Build, Gitleaks, TruffleHog, Trivy, OSV-Scanner, OWASP Dependency-Check, `npm audit`, `pip-audit`, OWASP ZAP, Nuclei, Checkov, Hadolint, MobSF, and Syft — alongside native built-in analyzers.
- **Dedicated Security Modules**:
  - Source Code (SAST), Secret Detection, Dependency & SBOM (CycloneDX 1.5 / SPDX 2.3), Infrastructure & Configuration
  - Website Passive Security (headers, HSTS, cookies, CORS, TLS) & REST/GraphQL API Inventory (OWASP API Top 10)
  - Database & Supabase Security Audit (RLS checks, permissive policies, `SECURITY DEFINER` `search_path`, storage buckets, Edge Function `verify_jwt`, role matrix, Security Advisor JSON import)
  - Authentication & Authorization, Mobile (Android APK & Flutter / OWASP MASVS), Windows Desktop Static (PE/COFF ASLR, DEP/NX, CFG, Authenticode), Payment Security, and Retail ERP Business Logic
- **Security Fix Center**: Diff preview, patch export, explicit-approval fix application with automatic backup and rollback, and full triage workflow.
- **Optional AI Security Assistant**: Offline deterministic guidance, local Ollama support, and optional OpenAI/Gemini/Claude (explicit consent required) in English and Bengali.
- **Professional Audit Reports**: Export to PDF, Excel (`.xlsx`), CSV, HTML, JSON, SARIF 2.1.0, CycloneDX SBOM, and SPDX SBOM.
- **Enterprise Operations**: WebSocket live scan monitor, encrypted `.ussbak` backup & restore, local scheduler, audit logs, and RBAC user management.

## Technology Stack

- **Frontend**: Next.js (App Router), React, TypeScript, Tailwind CSS, Lucide Icons, Recharts, TanStack Query, Zod
- **Desktop**: Tauri v2 (Windows EXE/MSI shell)
- **Backend**: Python FastAPI, asyncio scan workers, WebSockets, SQLite (default)
- **Testing**: `pytest`, `pytest-asyncio`, Node native test runner

## Quick Start (Windows 10 / Windows 11)

```powershell
# 1. Automated setup (checks prerequisites, creates .venv, installs Python & Node deps, migrates SQLite DB)
npm run setup

# 2. Start FastAPI backend (127.0.0.1:8742) and Next.js dashboard (127.0.0.1:3000)
npm run dev

# 3. Run automated backend + frontend unit, security, and integration tests
npm run test

# 4. Run end-to-end API workflow tests
npm run test:e2e

# 5. Run Unbroken Security Scanner against its own codebase
npm run security:scan

# 6. Build shared packages and production Next.js frontend
npm run build

# 7. Check installed external scanner engine health
npm run health
```

For building the Windows desktop installer (`npm run desktop:build`), Rust (`cargo`), Microsoft C++ Build Tools, and WebView2 Runtime are required. See [docs/WINDOWS_SETUP.md](docs/WINDOWS_SETUP.md).

## Repository Structure

```text
unbroken-security-scanner/
├── apps/
│   ├── api/            # FastAPI REST & WebSocket server
│   ├── desktop/        # Tauri v2 Windows desktop shell
│   └── web/            # Next.js App Router dashboard (30+ views)
├── backend/
│   ├── ai_assistant/   # Optional Ollama / Cloud AI & offline explainer
│   ├── database/       # SQLite manager, migrations, encrypted backups
│   ├── reports/        # PDF, XLSX, CSV, HTML, JSON, SARIF, SBOM exporters
│   ├── scan_workers/   # Async scan orchestrator & progress events
│   ├── scanner_adapters/ # Modular external scanner CLI/API adapters
│   ├── scanner_engine/ # Scoring, tech detection, importer, built-in analyzers
│   ├── scheduler/      # Local background scan scheduler
│   └── security/       # Auth/RBAC, Fernet vault, redaction, SSRF/ZIP guards
├── packages/           # Shared TypeScript packages & UI/rule tokens
├── scanners/manifests/ # Curated offline vulnerability advisory database
├── migrations/         # Versioned SQLite schema migrations
├── scripts/            # Windows PowerShell setup, dev, build, health, backup scripts
├── tests/              # Unit, security, integration, e2e tests & vulnerable fixtures
└── docs/               # Setup, security architecture, threat model, licenses, reports
```

> **Note**: Python subpackages under `backend/` use underscores (`scanner_engine`, `scanner_adapters`, `scan_workers`, `ai_assistant`) rather than hyphens so standard Python imports work cleanly across platforms.

## Documentation

- [Beginner-Friendly Windows Setup Guide](docs/WINDOWS_SETUP.md)
- [Security Architecture](docs/SECURITY_ARCHITECTURE.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Scanner Licensing & Platform Compatibility](docs/SCANNER_LICENSES.md)
- [Supported Feature & Limitation Matrix](docs/FEATURE_MATRIX.md)
- [Implementation Progress](docs/PROGRESS.md)
- [Test Execution & Self-Assessment Report](docs/TEST_AND_SELF_ASSESSMENT_REPORT.md)
