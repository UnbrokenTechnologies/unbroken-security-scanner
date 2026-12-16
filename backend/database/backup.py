"""Encrypted backup and verified restore manager (excludes plaintext secrets)."""

from __future__ import annotations

import io
import json
import os
import shutil
import sqlite3
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet

from backend.config import Settings
from backend.security.crypto import derive_key_from_passphrase, sha256_file


def create_encrypted_backup(
    settings: Settings,
    passphrase: str,
    backup_type: str = "manual",
) -> dict[str, Any]:
    """Create a passphrase-encrypted .ussbak backup archive (DB snapshot without plaintext secrets)."""
    if len(passphrase) < 8:
        raise ValueError("Backup passphrase must be at least 8 characters.")

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = settings.data_dir / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    tmp_db = backup_dir / f".snapshot_{ts}.db"
    out_file = backup_dir / f"unbroken_backup_{ts}.ussbak"

    # Safe SQLite online backup API, then scrub encrypted_secrets table from portable backup if requested
    src_conn = sqlite3.connect(settings.database_path)
    dst_conn = sqlite3.connect(tmp_db)
    try:
        src_conn.backup(dst_conn)
        # Never export encrypted_secrets tied to machine master key inside portable backups
        dst_conn.execute("DELETE FROM encrypted_secrets")
        dst_conn.commit()
    finally:
        dst_conn.close()
        src_conn.close()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(tmp_db, arcname="unbroken_scanner.db")
        manifest = {
            "app": settings.app_name,
            "version": settings.version,
            "backup_type": backup_type,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "excludes_secrets": True,
        }
        zf.writestr("manifest.json", json.dumps(manifest, indent=2))
    tmp_db.unlink(missing_ok=True)

    salt = os.urandom(16)
    key = derive_key_from_passphrase(passphrase, salt)
    token = Fernet(key).encrypt(buf.getvalue())
    # Format: USSBAK1|<16-byte-salt>|<fernet-ciphertext>
    out_file.write_bytes(b"USSBAK1|" + salt + b"|" + token)

    return {
        "file_path": str(out_file),
        "size_bytes": out_file.stat().st_size,
        "sha256_hash": sha256_file(out_file),
        "encrypted": True,
    }


def _decrypt_backup_bytes(backup_path: Path, passphrase: str) -> bytes:
    raw = backup_path.read_bytes()
    if not raw.startswith(b"USSBAK1|"):
        raise ValueError("Invalid backup file header.")
    parts = raw.split(b"|", 2)
    if len(parts) != 3:
        raise ValueError("Malformed backup archive.")
    salt, token = parts[1], parts[2]
    key = derive_key_from_passphrase(passphrase, salt)
    return Fernet(key).decrypt(token)


def preview_backup(backup_path: Path, passphrase: str) -> dict[str, Any]:
    zip_bytes = _decrypt_backup_bytes(backup_path, passphrase)
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        names = zf.namelist()
        manifest = json.loads(zf.read("manifest.json").decode("utf-8")) if "manifest.json" in names else {}
    return {"valid": True, "files": names, "manifest": manifest}


def restore_backup(settings: Settings, backup_path: Path, passphrase: str, confirm: bool = False) -> dict[str, Any]:
    if not confirm:
        raise ValueError("Explicit restore confirmation (confirm=true) is required.")
    zip_bytes = _decrypt_backup_bytes(backup_path, passphrase)
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        if "unbroken_scanner.db" not in zf.namelist():
            raise ValueError("Backup archive does not contain unbroken_scanner.db.")
        db_bytes = zf.read("unbroken_scanner.db")

    # Safety pre-restore copy
    if settings.database_path.exists():
        shutil.copy2(settings.database_path, settings.database_path.with_suffix(".db.pre_restore"))
    settings.database_path.write_bytes(db_bytes)
    return {"restored": True, "database_path": str(settings.database_path)}
