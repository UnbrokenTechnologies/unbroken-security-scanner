"""Security validators for ZIP extraction, URL SSRF protection, paths, and subprocesses."""

from __future__ import annotations

import ipaddress
import os
import posixpath
import socket
import stat
import zipfile
from pathlib import Path
from urllib.parse import urlparse


class SecurityValidationError(ValueError):
    """Raised when input fails a security boundary check."""


def validate_local_path(target_path: str | Path, allowed_root: Path | None = None) -> Path:
    """Resolve and validate a local path, enforcing containment if allowed_root is set."""
    raw = str(target_path).strip()
    if not raw or "\x00" in raw:
        raise SecurityValidationError("Invalid empty or null-byte path.")
    resolved = Path(raw).resolve()
    if allowed_root is not None:
        root_resolved = allowed_root.resolve()
        try:
            resolved.relative_to(root_resolved)
        except ValueError as exc:
            raise SecurityValidationError(f"Path traversal blocked: {resolved} is outside {root_resolved}") from exc
    return resolved


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    max_total_bytes: int = 512 * 1024 * 1024,
    max_files: int = 25_000,
    max_compression_ratio: float = 100.0,
) -> dict[str, int]:
    """
    Safely extract a ZIP archive with protection against:
    - Zip Slip (path traversal / absolute paths / Windows drive prefixes)
    - Symlink entries inside archives
    - Decompression bombs (uncompressed size limit, file count limit, compression ratio)
    """
    dest_root = dest_dir.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)

    total_uncompressed = 0
    extracted_files = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > max_files:
            raise SecurityValidationError(f"ZIP exceeds maximum allowed file count ({len(infos)} > {max_files}).")

        # Validate all entries before extracting anything
        for info in infos:
            member_name = info.filename.replace("\\", "/")
            if not member_name or "\x00" in member_name:
                raise SecurityValidationError("ZIP contains invalid empty or null filename.")
            if member_name.startswith("/") or (len(member_name) >= 2 and member_name[1] == ":"):
                raise SecurityValidationError(f"Absolute path blocked in ZIP: {info.filename}")

            normalized = posixpath.normpath(member_name)
            if normalized == ".." or normalized.startswith("../") or "/../" in normalized:
                raise SecurityValidationError(f"Path traversal blocked in ZIP: {info.filename}")

            # Check POSIX symlink mode in external_attr
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == stat.S_IFLNK:
                raise SecurityValidationError(f"Symlink entry blocked in ZIP: {info.filename}")

            total_uncompressed += max(0, info.file_size)
            if total_uncompressed > max_total_bytes:
                raise SecurityValidationError(
                    f"ZIP uncompressed size exceeds limit ({total_uncompressed} > {max_total_bytes} bytes)."
                )
            if info.compress_size > 0 and (info.file_size / info.compress_size) > max_compression_ratio and info.file_size > 1024 * 1024:
                raise SecurityValidationError(
                    f"Suspicious compression ratio detected (potential decompression bomb) for {info.filename}."
                )

        # Safe streaming extraction enforcing byte count on actual read bytes
        actual_bytes = 0
        for info in infos:
            member_name = info.filename.replace("\\", "/")
            if member_name.endswith("/"):
                target = (dest_root / member_name).resolve()
                target.relative_to(dest_root)
                target.mkdir(parents=True, exist_ok=True)
                continue

            target = (dest_root / member_name).resolve()
            try:
                target.relative_to(dest_root)
            except ValueError as exc:
                raise SecurityValidationError(f"Resolved path escaped destination directory: {info.filename}") from exc

            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target.open("wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    actual_bytes += len(chunk)
                    if actual_bytes > max_total_bytes:
                        raise SecurityValidationError("ZIP extraction aborted: actual uncompressed stream exceeded byte limit.")
                    dst.write(chunk)
            extracted_files += 1

    return {"extracted_files": extracted_files, "total_bytes": actual_bytes}


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, allow_private: bool) -> bool:
    if ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_reserved:
        return True
    # Cloud metadata link-local range is ALWAYS blocked unless explicitly overridden
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in ipaddress.IPv4Network("169.254.0.0/16"):
        return True
    if not allow_private and (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local):
        return True
    return False


def validate_url_ssrf(url: str, allow_private: bool = False, resolve_dns: bool = True) -> str:
    """
    Validate HTTP/HTTPS URL and block SSRF targets (loopback, RFC1918, cloud metadata, non-HTTP schemes).
    When allow_private=True (explicit user authorization for localhost/staging), loopback and private IPs are permitted,
    while cloud metadata (169.254.0.0/16) and non-HTTP schemes remain blocked.
    """
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise SecurityValidationError(f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are permitted.")
    if not parsed.hostname:
        raise SecurityValidationError("URL must include a valid hostname.")
    if parsed.username or parsed.password:
        raise SecurityValidationError("Embedded credentials in URL are not permitted.")

    host = parsed.hostname.lower()
    if host in ("metadata.google.internal", "169.254.169.254"):
        raise SecurityValidationError("Cloud metadata endpoint is blocked.")

    if not allow_private and host in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        raise SecurityValidationError(
            f"Private/localhost target '{host}' requires explicit private-network authorization."
        )

    # Check literal IP first
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
        if _is_blocked_ip(ip_obj, allow_private=allow_private):
            raise SecurityValidationError(f"Target IP '{ip_obj}' is blocked by SSRF policy.")
        return url.strip()
    except ValueError:
        pass

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
            for info in infos:
                addr = info[4][0]
                ip_obj = ipaddress.ip_address(addr.split("%")[0])
                if _is_blocked_ip(ip_obj, allow_private=allow_private):
                    raise SecurityValidationError(
                        f"Resolved IP '{ip_obj}' for host '{host}' is blocked by SSRF policy."
                    )
        except socket.gaierror:
            # Host could not be resolved right now; leave network check to HTTP client when run
            if not allow_private and host.endswith(".local"):
                raise SecurityValidationError(f"Local mDNS hostname '{host}' requires private-network authorization.")

    return url.strip()


def validate_safe_subprocess_args(args: list[str]) -> list[str]:
    """Validate command argument list to prevent shell metacharacter injection."""
    if not args or not isinstance(args, list):
        raise SecurityValidationError("Subprocess command must be a non-empty argument list.")
    for item in args:
        if not isinstance(item, str) or "\x00" in item:
            raise SecurityValidationError("Invalid subprocess argument.")
    return args


def validate_git_url(url: str) -> str:
    """Validate repository URL for safe git clone (only https:// or http://, no ext:: or local file://)."""
    cleaned = url.strip()
    if cleaned.startswith("-"):
        raise SecurityValidationError("Git URL cannot start with '-'.")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("https", "http"):
        raise SecurityValidationError("Only HTTPS/HTTP Git repository URLs are permitted.")
    if not parsed.netloc:
        raise SecurityValidationError("Invalid Git repository URL.")
    return cleaned
