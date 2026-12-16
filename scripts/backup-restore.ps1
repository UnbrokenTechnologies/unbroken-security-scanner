param(
    [ValidateSet("backup", "restore")]
    [string]$Action = "backup",
    [Parameter(Mandatory=$true)]
    [string]$Passphrase,
    [string]$FilePath = ""
)
$ErrorActionPreference = "Stop"

if ($Action -eq "backup") {
    .\.venv\Scripts\python.exe -c "import sys; from backend.config import get_settings; from backend.database.backup import create_encrypted_backup; print(create_encrypted_backup(get_settings(), sys.argv[1]))" "$Passphrase"
} else {
    if (-not $FilePath) { throw "Provide -FilePath for restore." }
    .\.venv\Scripts\python.exe -c "import sys; from pathlib import Path; from backend.config import get_settings; from backend.database.backup import restore_backup; print(restore_backup(get_settings(), Path(sys.argv[1]), sys.argv[2], confirm=True))" "$FilePath" "$Passphrase"
}
