"""Local background scan scheduler for daily/weekly/monthly and folder-change triggers."""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timedelta, timezone

from backend.database.db import DatabaseManager
from backend.scan_workers.orchestrator import ScanOrchestrator

logger = logging.getLogger("unbroken_scanner")


class LocalScanScheduler:
    def __init__(self, db: DatabaseManager, orchestrator: ScanOrchestrator) -> None:
        self.db = db
        self.orchestrator = orchestrator
        self._task: asyncio.Task | None = None
        self._running = False

    def start(self) -> None:
        if not self._running:
            self._running = True
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        self._running = False
        if self._task:
            self._task.cancel()

    async def _loop(self) -> None:
        while self._running:
            try:
                await self._tick()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning("Scheduler tick error: %s", exc)
            await asyncio.sleep(30)

    async def _tick(self) -> None:
        now = datetime.now(timezone.utc)
        conn = await self.db.connect()
        try:
            cur = await conn.execute(
                "SELECT * FROM scan_schedules WHERE enabled = 1 AND next_run_at IS NOT NULL"
            )
            rows = await cur.fetchall()
            for row in rows:
                try:
                    due = datetime.fromisoformat(row["next_run_at"].replace("Z", "+00:00"))
                except Exception:
                    continue
                if due <= now:
                    scan_id = f"scan-{uuid.uuid4().hex[:12]}"
                    await conn.execute(
                        "INSERT INTO scans (id, project_id, profile_id, mode, status, authorized_by) VALUES (?, ?, ?, 'quick', 'queued', 'scheduler')",
                        (scan_id, row["project_id"], row["profile_id"]),
                    )
                    delta = timedelta(days=1) if row["schedule_type"] == "daily" else (
                        timedelta(days=7) if row["schedule_type"] == "weekly" else timedelta(days=30)
                    )
                    await conn.execute(
                        "UPDATE scan_schedules SET last_run_at = ?, next_run_at = ? WHERE id = ?",
                        (now.isoformat(), (now + delta).isoformat(), row["id"]),
                    )
                    await conn.commit()
                    await self.orchestrator.start_scan(scan_id, {"modules": ["secrets", "dependencies", "source_code", "configuration"]})
        finally:
            await conn.close()
