$ErrorActionPreference = "Stop"
Write-Host "Starting Unbroken Security Scanner (API + Web Dashboard)..." -ForegroundColor Cyan

$apiProc = Start-Process -FilePath ".\.venv\Scripts\python.exe" -ArgumentList "-m", "uvicorn", "apps.api.main:app", "--host", "127.0.0.1", "--port", "8742" -PassThru -NoNewWindow
Write-Host "FastAPI backend running at http://127.0.0.1:8742 (PID $($apiProc.Id))"

try {
    npm --workspace=apps/web run dev
} finally {
    if ($apiProc -and -not $apiProc.HasExited) {
        Stop-Process -Id $apiProc.Id -Force
    }
}
