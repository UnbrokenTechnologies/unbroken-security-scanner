$ErrorActionPreference = "Stop"
Write-Host "Initializing and migrating SQLite database..." -ForegroundColor Cyan
.\.venv\Scripts\python.exe -c "import asyncio; from backend.config import get_settings; from backend.database.db import DatabaseManager; asyncio.run(DatabaseManager(get_settings()).initialize()); print('Database initialized successfully.')"
