$ErrorActionPreference = "Stop"
Write-Host "=== Building Windows Desktop Application (Tauri) ===" -ForegroundColor Cyan

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Host "Rust/Cargo is not installed on this machine." -ForegroundColor Yellow
    Write-Host "Install Rust (https://rustup.rs/), Microsoft C++ Build Tools, and WebView2 Runtime, then run:"
    Write-Host "  npx --yes @tauri-apps/cli@2 build"
    exit 1
}

npm run build
Push-Location apps\desktop
npx @tauri-apps/cli@2 build
Pop-Location
