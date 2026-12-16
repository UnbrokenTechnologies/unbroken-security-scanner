$ErrorActionPreference = "Stop"
Write-Host "=== Unbroken Security Scanner - Prerequisite Check ===" -ForegroundColor Cyan

$checks = @(
    @{ Name = "Python 3.11+"; Cmd = "python"; Args = "--version" },
    @{ Name = "Node.js 20+"; Cmd = "node"; Args = "--version" },
    @{ Name = "npm"; Cmd = "npm"; Args = "--version" },
    @{ Name = "Git"; Cmd = "git"; Args = "--version" },
    @{ Name = "Rust / Cargo (Optional for Desktop Build)"; Cmd = "cargo"; Args = "--version" },
    @{ Name = "Docker (Optional for Linux Scanners)"; Cmd = "docker"; Args = "--version" }
)

foreach ($c in $checks) {
    $found = Get-Command $c.Cmd -ErrorAction SilentlyContinue
    if ($found) {
        $ver = & $c.Cmd $c.Args 2>&1 | Select-Object -First 1
        Write-Host "[OK]   $($c.Name): $ver" -ForegroundColor Green
    } else {
        Write-Host "[MISS] $($c.Name): Not found on PATH" -ForegroundColor Yellow
    }
}
