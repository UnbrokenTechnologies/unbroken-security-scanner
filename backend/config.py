"""Application configuration and structured logging setup."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from pydantic import BaseModel, Field


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseModel):
    app_name: str = "Unbroken Security Scanner"
    vendor: str = "Unbroken Technologies"
    version: str = "1.0.0"

    host: str = Field(default_factory=lambda: os.getenv("USS_HOST", "127.0.0.1"))
    port: int = Field(default_factory=lambda: int(os.getenv("USS_PORT", "8742")))
    web_origin: str = Field(default_factory=lambda: os.getenv("USS_WEB_ORIGIN", "http://127.0.0.1:3000"))

    auth_mode: str = Field(default_factory=lambda: os.getenv("USS_AUTH_MODE", "local_single_user"))
    jwt_secret: str = Field(default_factory=lambda: os.getenv("USS_JWT_SECRET", ""))
    master_key: str = Field(default_factory=lambda: os.getenv("USS_MASTER_KEY", ""))

    data_dir: Path = Field(default_factory=lambda: Path(os.getenv("USS_DATA_DIR", str(BASE_DIR / "data"))).resolve())
    database_path: Path = Field(default_factory=lambda: Path(os.getenv("USS_DATA_DIR", str(BASE_DIR / "data"))).resolve() / "unbroken_scanner.db")

    max_upload_mb: int = Field(default_factory=lambda: int(os.getenv("USS_MAX_UPLOAD_MB", "250")))
    max_zip_extract_mb: int = Field(default_factory=lambda: int(os.getenv("USS_MAX_ZIP_EXTRACT_MB", "512")))
    max_concurrent_scanners: int = Field(default_factory=lambda: int(os.getenv("USS_MAX_CONCURRENT_SCANNERS", "3")))
    scanner_timeout_seconds: int = Field(default_factory=lambda: int(os.getenv("USS_SCANNER_TIMEOUT_SECONDS", "300")))
    allow_private_network_targets: bool = Field(
        default_factory=lambda: os.getenv("USS_ALLOW_PRIVATE_NETWORK_TARGETS", "false").lower() == "true"
    )

    ollama_url: str = Field(default_factory=lambda: os.getenv("USS_OLLAMA_URL", "http://127.0.0.1:11434"))
    ollama_model: str = Field(default_factory=lambda: os.getenv("USS_OLLAMA_MODEL", "llama3.2"))


def get_settings() -> Settings:
    settings = Settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("workspaces", "uploads", "reports", "backups", "cache", "logs"):
        (settings.data_dir / sub).mkdir(parents=True, exist_ok=True)
    return settings


def configure_logging(data_dir: Path) -> logging.Logger:
    log_dir = data_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("unbroken_scanner")
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        fmt = logging.Formatter(
            '{"ts":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":%(message)r}'
        )
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        fh = logging.FileHandler(log_dir / "scanner.log", encoding="utf-8")
        fh.setFormatter(fmt)
        logger.addHandler(sh)
        logger.addHandler(fh)
    return logger
