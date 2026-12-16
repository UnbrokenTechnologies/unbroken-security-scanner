# Beginner-Friendly Windows 10 / 11 Setup Guide

## Prerequisites

1. **Python 3.11+** (tested on Python 3.14.6): Download from https://www.python.org/downloads/ and check **"Add Python to PATH"**.
2. **Node.js 20+** and **npm 10+** (tested on Node v23.8.0 / npm 11.21.1).
3. **Git for Windows**: Needed for cloning public/private GitHub repositories.
4. **Optional — Tauri Windows Desktop Installer (`npm run desktop:build`)**:
   - **Rust** (`https://rustup.rs/`)
   - **Microsoft C++ Build Tools** (Desktop development with C++)
   - **Microsoft Edge WebView2 Runtime** (pre-installed on Windows 11)
5. **Optional — External Open-Source Scanners**:
   - **Bandit** (Python SAST): Installed automatically into `.venv` by `npm run setup`.
   - **Gitleaks, Trivy, Syft, OSV-Scanner, Checkov, Hadolint**: Native Windows binaries installable via `winget` or `scoop` (see `scripts/install-scanners.ps1`). Always verify SHA256 checksums for manual downloads.
   - **Semgrep CE & MobSF**: Recommended on Windows via **WSL2** or **Docker Desktop**. Docker is NOT required for the rest of the application.
6. **Optional — Local AI (Ollama)**:
   - Install Ollama for Windows (`https://ollama.com/`) and pull a local model (e.g., `ollama pull llama3.2`).

## Step-by-Step Setup

1. Open PowerShell in `unbroken-security-scanner`.
2. Run `npm run setup`.
3. Run `npm run dev` and open `http://127.0.0.1:3000`.
4. To verify scanner availability, open **Scanner Manager** in the sidebar or run `npm run health`.
