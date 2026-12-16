"""Security control tests: secret redaction, ZIP traversal/bomb, SSRF, command injection, password hashing, RBAC, AI privacy, encrypted backups."""

from __future__ import annotations

import zipfile
from pathlib import Path
import pytest

from backend.ai_assistant.assistant import AIConsentError, explain_vulnerability_with_ai
from backend.config import Settings
from backend.database.backup import create_encrypted_backup, preview_backup, restore_backup
from backend.database.db import DatabaseManager
from backend.security.auth import create_access_token, permissions_for_roles, verify_access_token
from backend.security.crypto import hash_password, verify_password
from backend.security.redaction import redact_secrets
from backend.security.validators import (
    SecurityValidationError,
    safe_extract_zip,
    validate_git_url,
    validate_local_path,
    validate_safe_subprocess_args,
    validate_url_ssrf,
)


def test_secret_redaction_masks_credentials():
    aws_dummy = "AKIA" + "1234567890ABCDEF"
    gh_dummy = "ghp_" + "abcdefghijklmnopqrstuvwxyz123456"
    stripe_dummy = "sk_live_" + "51Nabcdef1234567890abcdef"
    sample = (
        f'AWS="{aws_dummy}" '
        f'GH="{gh_dummy}" '
        'DB="postgresql://admin:MySecretPass123@db.internal:5432/prod" '
        f'STRIPE="{stripe_dummy}"'
    )
    redacted = redact_secrets(sample)
    assert aws_dummy not in redacted
    assert gh_dummy not in redacted
    assert "MySecretPass123" not in redacted
    assert stripe_dummy not in redacted
    assert "REDACTED" in redacted


def test_zip_slip_traversal_blocked(tmp_path: Path):
    zpath = tmp_path / "evil.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("../../evil.txt", "pwned")
    with pytest.raises(SecurityValidationError, match="Path traversal"):
        safe_extract_zip(zpath, tmp_path / "out")


def test_zip_bomb_size_limit_blocked(tmp_path: Path):
    zpath = tmp_path / "bomb.zip"
    with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", "A" * (2 * 1024 * 1024))
    with pytest.raises(SecurityValidationError):
        safe_extract_zip(zpath, tmp_path / "out", max_total_bytes=100 * 1024)


def test_ssrf_blocks_private_and_metadata_targets():
    with pytest.raises(SecurityValidationError):
        validate_url_ssrf("http://169.254.169.254/latest/meta-data/", allow_private=True, resolve_dns=False)
    with pytest.raises(SecurityValidationError):
        validate_url_ssrf("http://127.0.0.1:8080/admin", allow_private=False, resolve_dns=False)
    with pytest.raises(SecurityValidationError):
        validate_url_ssrf("file:///C:/Windows/win.ini", allow_private=True, resolve_dns=False)
    # Localhost allowed when explicitly authorized
    assert validate_url_ssrf("http://127.0.0.1:3000", allow_private=True, resolve_dns=False) == "http://127.0.0.1:3000"


def test_command_injection_and_git_url_guards(tmp_path: Path):
    with pytest.raises(SecurityValidationError):
        validate_git_url("ext::sh -c whoami")
    with pytest.raises(SecurityValidationError):
        validate_git_url("-u/tmp/evil")
    with pytest.raises(SecurityValidationError):
        validate_local_path(tmp_path / ".." / "outside", allowed_root=tmp_path)
    with pytest.raises(SecurityValidationError):
        validate_safe_subprocess_args(["bandit\x00evil"])


def test_password_hashing_and_jwt_rbac():
    pw_hash = hash_password("StrongPass!2026")
    assert verify_password("StrongPass!2026", pw_hash) is True
    assert verify_password("WrongPass", pw_hash) is False

    token = create_access_token("u1", "alice", ["auditor"], "secret-key-123")
    claims = verify_access_token(token, "secret-key-123")
    assert claims["sub"] == "u1"
    perms = permissions_for_roles(claims["roles"])
    assert "reports:export" in perms
    assert "fixes:apply" not in perms


@pytest.mark.asyncio
async def test_ai_blocks_cloud_without_explicit_consent(tmp_path: Path):
    settings = Settings(data_dir=tmp_path, database_path=tmp_path / "test.db")
    db = DatabaseManager(settings)
    await db.initialize()

    finding = {"id": "v1", "title": "SQL Injection", "severity": "critical", "scanner_name": "builtin-sast"}
    with pytest.raises(AIConsentError):
        await explain_vulnerability_with_ai(finding, settings, db, provider="openai", cloud_consent=False)

    # Offline deterministic works in English & Bengali
    bn = await explain_vulnerability_with_ai(finding, settings, db, provider="none", language="bn")
    assert bn["provider"] == "deterministic-offline"
    assert bn["requires_manual_approval"] is True


@pytest.mark.asyncio
async def test_encrypted_backup_and_restore_excludes_secrets(tmp_path: Path):
    settings = Settings(data_dir=tmp_path, database_path=tmp_path / "test.db")
    db = DatabaseManager(settings)
    await db.initialize()
    await db.store_secret("ai_openai_api_key", "sk-secret-do-not-backup")

    bak = create_encrypted_backup(settings, "BackupPassphrase!2026")
    bak_path = Path(bak["file_path"])
    assert bak_path.exists()
    prev = preview_backup(bak_path, "BackupPassphrase!2026")
    assert prev["valid"] is True
    assert prev["manifest"]["excludes_secrets"] is True

    with pytest.raises(ValueError, match="confirmation"):
        restore_backup(settings, bak_path, "BackupPassphrase!2026", confirm=False)

    res = restore_backup(settings, bak_path, "BackupPassphrase!2026", confirm=True)
    assert res["restored"] is True
    # Verify secret was NOT exported in portable backup
    assert await db.get_secret("ai_openai_api_key") is None
