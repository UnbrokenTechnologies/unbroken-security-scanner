$ErrorActionPreference = "Stop"
Write-Host "Running end-to-end API + Scan + Report workflow tests..." -ForegroundColor Cyan
.\.venv\Scripts\python.exe -m pytest tests\e2e -v
