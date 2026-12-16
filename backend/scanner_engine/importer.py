"""Project Import Module supporting 12 authorized source types with strict security guards."""

from __future__ import annotations

import os
import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any

from backend.config import Settings
from backend.scanner_engine.detector import DEFAULT_EXCLUDED_DIRS, detect_technologies
from backend.security.validators import (
    SecurityValidationError,
    safe_extract_zip,
    validate_git_url,
    validate_local_path,
    validate_url_ssrf,
)


SUPPORTED_IMPORT_TYPES = {
    "github_public",
    "github_private",
    "local_folder",
    "zip_archive",
    "live_url",
    "localhost_url",
    "openapi_spec",
    "postman_collection",
    "android_apk",
    "database_connection",
    "docker_image",
    "windows_binary",
}


def _copy_filtered_tree(src: Path, dst: Path, exclusions: set[str], max_bytes: int) -> tuple[int, int]:
    file_count = 0
    total_bytes = 0
    dst.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(src, followlinks=False):
        dirs[:] = [d for d in dirs if d not in exclusions]
        rel_root = Path(root).relative_to(src)
        (dst / rel_root).mkdir(parents=True, exist_ok=True)
        for fname in files:
            src_file = Path(root) / fname
            if src_file.is_symlink():
                continue
            size = src_file.stat().st_size
            total_bytes += size
            if total_bytes > max_bytes:
                raise SecurityValidationError(f"Project exceeds maximum workspace size limit ({max_bytes} bytes).")
            shutil.copy2(src_file, dst / rel_root / fname)
            file_count += 1
    return file_count, total_bytes


def import_local_folder(
    source_folder: str,
    workspace_dir: Path,
    exclusions: list[str] | None = None,
    max_bytes: int = 512 * 1024 * 1024,
    read_only_inplace: bool = True,
) -> dict[str, Any]:
    src = validate_local_path(source_folder)
    if not src.exists() or not src.is_dir():
        raise SecurityValidationError(f"Local folder does not exist: {src}")

    excl = set(DEFAULT_EXCLUDED_DIRS) | set(exclusions or [])
    if read_only_inplace:
        # Read-only reference; count eligible files without duplicating huge repos unnecessarily
        file_count = 0
        total_bytes = 0
        for root, dirs, files in os.walk(src, followlinks=False):
            dirs[:] = [d for d in dirs if d not in excl]
            for f in files:
                fp = Path(root) / f
                if not fp.is_symlink():
                    file_count += 1
                    total_bytes += fp.stat().st_size
        target_path = src
    else:
        file_count, total_bytes = _copy_filtered_tree(src, workspace_dir, excl, max_bytes)
        target_path = workspace_dir

    tech = detect_technologies(target_path, list(excl))
    return {
        "local_workspace_path": str(target_path),
        "file_count": file_count,
        "total_bytes": total_bytes,
        "technologies": tech,
    }


def import_zip_file(
    zip_path: Path,
    workspace_dir: Path,
    settings: Settings,
    exclusions: list[str] | None = None,
) -> dict[str, Any]:
    stats = safe_extract_zip(
        zip_path=zip_path,
        dest_dir=workspace_dir,
        max_total_bytes=settings.max_zip_extract_mb * 1024 * 1024,
    )
    tech = detect_technologies(workspace_dir, exclusions)
    return {
        "local_workspace_path": str(workspace_dir),
        "file_count": stats["extracted_files"],
        "total_bytes": stats["total_bytes"],
        "technologies": tech,
    }


def import_github_repo(
    repo_url: str,
    workspace_dir: Path,
    branch: str | None = None,
    access_token: str | None = None,
    exclusions: list[str] | None = None,
) -> dict[str, Any]:
    clean_url = validate_git_url(repo_url)
    if workspace_dir.exists():
        shutil.rmtree(workspace_dir, ignore_errors=True)
    workspace_dir.parent.mkdir(parents=True, exist_ok=True)

    cmd = ["git", "clone", "--depth", "1"]
    if branch:
        if branch.startswith("-"):
            raise SecurityValidationError("Invalid branch name.")
        cmd.extend(["--branch", branch])

    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    askpass_script: Path | None = None

    try:
        if access_token:
            # Never embed token in git URL or .git/config; pass via temporary GIT_ASKPASS helper
            askpass_script = workspace_dir.parent / f".askpass_{uuid.uuid4().hex}.cmd"
            askpass_script.write_text(f"@echo off\r\necho {access_token}\r\n", encoding="utf-8")
            env["GIT_ASKPASS"] = str(askpass_script)
            if clean_url.startswith("https://"):
                # Provide dummy username so git triggers askpass for password/token
                clean_url_auth = clean_url.replace("https://", "https://x-access-token@", 1)
            else:
                clean_url_auth = clean_url
            cmd.extend([clean_url_auth, str(workspace_dir)])
        else:
            cmd.extend([clean_url, str(workspace_dir)])

        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=180, shell=False)
        if proc.returncode != 0:
            raise SecurityValidationError(f"Git clone failed: {proc.stderr.strip()[:400]}")

        # Strip remote URL in .git/config so no username/auth artifact remains
        subprocess.run(
            ["git", "-C", str(workspace_dir), "remote", "set-url", "origin", clean_url],
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
        )
        sha_proc = subprocess.run(
            ["git", "-C", str(workspace_dir), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
        )
        commit_sha = sha_proc.stdout.strip() if sha_proc.returncode == 0 else None
        branch_proc = subprocess.run(
            ["git", "-C", str(workspace_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
        )
        resolved_branch = branch_proc.stdout.strip() if branch_proc.returncode == 0 else branch
    finally:
        if askpass_script and askpass_script.exists():
            askpass_script.unlink(missing_ok=True)

    tech = detect_technologies(workspace_dir, exclusions)
    total_bytes = sum(p.stat().st_size for p in workspace_dir.rglob("*") if p.is_file())
    return {
        "local_workspace_path": str(workspace_dir),
        "branch": resolved_branch,
        "commit_sha": commit_sha,
        "file_count": tech["file_count"],
        "total_bytes": total_bytes,
        "technologies": tech,
    }


def import_uploaded_artifact(
    uploaded_file: Path,
    workspace_dir: Path,
    source_type: str,
) -> dict[str, Any]:
    workspace_dir.mkdir(parents=True, exist_ok=True)
    dest = workspace_dir / uploaded_file.name
    shutil.copy2(uploaded_file, dest)
    tech = detect_technologies(workspace_dir)
    if source_type == "openapi_spec" and "REST API" not in tech["detected"]:
        tech["detected"].append("REST API")
    elif source_type == "postman_collection" and "REST API" not in tech["detected"]:
        tech["detected"].append("REST API")
    elif source_type == "android_apk" and "Android APK" not in tech["detected"]:
        tech["detected"].append("Android APK")
    elif source_type == "windows_binary" and "Windows desktop software" not in tech["detected"]:
        tech["detected"].append("Windows desktop software")

    return {
        "local_workspace_path": str(workspace_dir),
        "artifact_path": str(dest),
        "file_count": 1,
        "total_bytes": dest.stat().st_size,
        "technologies": tech,
    }


def import_url_target(url: str, source_type: str, allow_private: bool) -> dict[str, Any]:
    if source_type == "localhost_url":
        allow_private = True
    clean = validate_url_ssrf(url, allow_private=allow_private, resolve_dns=True)
    return {
        "target_url": clean,
        "technologies": {"detected": ["Web Application"], "unsupported": [], "evidence": {}, "file_count": 0},
    }
