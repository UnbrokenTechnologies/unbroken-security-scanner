$ErrorActionPreference = "Stop"
Write-Host "=== Checking Scanner Engine Health ===" -ForegroundColor Cyan
$pyCode = @'
import asyncio, json
from backend.scanner_adapters.external_adapters import get_all_adapters

async def main():
    res = {}
    for k, v in get_all_adapters().items():
        res[k] = await v.detect()
    print(json.dumps(res, indent=2))

asyncio.run(main())
'@
.\.venv\Scripts\python.exe -c $pyCode
