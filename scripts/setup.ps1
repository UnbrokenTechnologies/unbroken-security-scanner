$ErrorActionPreference = "Stop"
Write-Host "=== Setting up Unbroken Security Scanner ===" -ForegroundColor Cyan

& "$PSScriptRoot\check-prerequisites.ps1"

if (-not (Test-Path ".venv")) {
    Write-Host "Creating Python virtual environment (.venv)..."
    python -m venv .venv
}

Write-Host "Installing Python backend dependencies..."
.\.venv\Scripts\pip.exe install -r backend\requirements.txt

Write-Host "Installing Node.js workspace dependencies..."
npm install

if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "Created .env from .env.example"
}

& "$PSScriptRoot\migrate.ps1"
Write-Host "Setup complete! Run 'npm run dev' to start API and Web dashboard." -ForegroundColor Green
