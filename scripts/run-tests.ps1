$ErrorActionPreference = "Stop"
Write-Host "Running backend + frontend automated test suites..." -ForegroundColor Cyan
.\.venv\Scripts\python.exe -m pytest tests\unit tests\integration tests\security -v
npm --workspace=apps/web run test
