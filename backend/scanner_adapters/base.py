"""Base scanner adapter interface with safe subprocess execution and availability checks."""

from __future__ import annotations

import asyncio
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Any

from backend.scanner_engine.models import ScannerExecutionResult
from backend.security.redaction import redact_secrets
from backend.security.validators import validate_safe_subprocess_args


def find_executable(names: list[str]) -> str | None:
    """Locate an executable in PATH or current Python venv Scripts directory."""
    scripts_dir = Path(sys.executable).parent
    for name in names:
        candidate = scripts_dir / (name + (".exe" if os.name == "nt" and not name.endswith(".exe") else ""))
        if candidate.exists():
            return str(candidate)
        found = shutil.which(name)
        if found:
            return found
    return None


class BaseScannerAdapter:
    name: str = "base"
    binary_candidates: list[str] = []
    version_args: list[str] = ["--version"]
    module_name: str = "source_code"

    async def detect(self) -> dict[str, Any]:
        exe = find_executable(self.binary_candidates)
        if not exe:
            return {
                "scanner_name": self.name,
                "status": "unavailable",
                "installed_version": None,
                "binary_path": None,
                "health_status": "not_installed",
            }
        try:
            rc, out, err = await self._exec([exe, *self.version_args], timeout=15)
            version_text = (out or err).strip().splitlines()[0] if (out or err).strip() else "detected"
            return {
                "scanner_name": self.name,
                "status": "available",
                "installed_version": version_text[:120],
                "binary_path": exe,
                "health_status": "healthy" if rc == 0 else "warning",
            }
        except Exception as exc:
            return {
                "scanner_name": self.name,
                "status": "error",
                "installed_version": None,
                "binary_path": exe,
                "health_status": f"error: {exc}",
            }

    async def _exec(
        self,
        args: list[str],
        cwd: Path | None = None,
        timeout: int = 300,
    ) -> tuple[int, str, str]:
        validate_safe_subprocess_args(args)
        proc = await asyncio.create_subprocess_exec(
            *args,
            cwd=str(cwd) if cwd else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            raise TimeoutError(f"Scanner '{self.name}' timed out after {timeout}s.")
        return (
            proc.returncode or 0,
            stdout_b.decode("utf-8", errors="replace"),
            stderr_b.decode("utf-8", errors="replace"),
        )

    async def run(self, target_path: Path, config: dict[str, Any] | None = None) -> ScannerExecutionResult:
        raise NotImplementedError

    def _unavailable_result(self, reason: str) -> ScannerExecutionResult:
        return ScannerExecutionResult(
            scanner_name=self.name,
            module_name=self.module_name,
            status="unsupported",
            checks_applicable=0,
            checks_untested=1,
            checks_unsupported=1,
            error_message=reason,
        )

    @staticmethod
    def redact(text: str) -> str:
        return redact_secrets(text)
