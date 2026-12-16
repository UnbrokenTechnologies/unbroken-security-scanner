$ErrorActionPreference = "Stop"
Write-Host "Starting Unbroken Security Scanner in Production Mode..." -ForegroundColor Cyan

$apiProc = Start-Process -FilePath ".\.venv\Scripts\python.exe" -ArgumentList "-m", "uvicorn", "apps.api.main:app", "--host", "127.0.0.1", "--port", "8742" -PassThru -NoNewWindow
try {
    npm --workspace=apps/web run start
} finally {
    if ($apiProc -and -not $apiProc.HasExited) {
        Stop-Process -Id $apiProc.Id -Force
    }
}
