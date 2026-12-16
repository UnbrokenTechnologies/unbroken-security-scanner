# Automated Test Execution & Self-Assessment Report

## 1. Automated Test Results (Executed)

- **Python Backend Suite** (`.venv\Scripts\python.exe -m pytest tests -v`): **16 / 16 PASSED**
  - `tests/unit/test_scoring_and_detection.py` (4 tests): Untested/skipped scoring behavior, release gate enforcement, multi-stack technology detection.
  - `tests/security/test_security_controls.py` (8 tests): Secret redaction, Zip Slip traversal block, Zip decompression bomb block, SSRF private/metadata block, command/git URL injection guards, PBKDF2 password hashing & JWT RBAC, AI cloud consent gate, encrypted backup/restore without plaintext secrets.
  - `tests/integration/test_scanners_and_reports.py` (3 tests): Built-in SAST/Secrets/SCA + real Bandit CLI execution + Supabase SQL + OpenAPI checks against vulnerable fixtures; Windows PE static inspection without execution; PDF, XLSX, CSV, HTML, JSON, SARIF, CycloneDX, and SPDX report exports.
  - `tests/e2e/test_full_workflow.py` (1 test): Full FastAPI lifecycle from local folder import -> offline scan -> score calculation -> Fix Center explicit-approval patch apply & rollback -> PDF/SARIF report download -> audit log verification.
- **Frontend & Shared Package Tests** (`npm --workspace=apps/web run test`): **2 / 2 PASSED**
  - Verified Next.js production build output (`apps/web/.next/BUILD_ID`) across all 33 App Router routes.
  - Verified `@unbroken/scoring-engine` TypeScript build and score formatting.

## 2. Self-Security Assessment (`npm run security:scan`)

Executed Unbroken Security Scanner against its own repository (excluding `tests`, `fixtures`, `.venv`, `node_modules`, `.next`, `data`):
- `builtin-secrets`: `completed`, 0 findings (114 passed)
- `builtin-sast`: `completed`, 0 findings (99 passed)
- `builtin-sca`: `completed`, 0 findings (32 passed)
- `bandit` (v1.9.4): `completed`, 17 findings (0 critical, 0 high, 1 medium `B104` on `"0.0.0.0"` inside SSRF blocklist `backend/security/validators.py`, 16 low `B110`/`B112`/`B404`/`B603`/`B607` items).
- **Assessment Score**: `79.15` (across executed scanners; `release_gate_status: pass`).

## 3. Known Limitations & Gaps on Current Host
- Rust (`cargo`/`rustc`), Microsoft C++ Build Tools, Docker, and WSL2 are not installed on this machine, so the Tauri desktop installer (`npm run desktop:build`) was not compiled into an `.exe`/`.msi` binary here.
- External CLI scanners not installed on this machine (`semgrep`, `gitleaks`, `trufflehog`, `trivy`, `osv-scanner`, `dependency-check`, `nuclei`, `checkov`, `hadolint`, `syft`, `pip-audit`, `zap`, `mobsf`) accurately report `unavailable` / `unsupported` until installed.
