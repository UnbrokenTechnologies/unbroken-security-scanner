"""Authentication, HMAC JWT-compatible tokens, and RBAC enforcement."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Callable

from fastapi import Depends, HTTPException, Request, status

from backend.config import Settings, get_settings
from backend.security.crypto import generate_token


ROLE_PERMISSIONS: dict[str, set[str]] = {
    "super_admin": {
        "projects:read",
        "projects:write",
        "scans:run",
        "scans:active",
        "vulnerabilities:read",
        "vulnerabilities:triage",
        "fixes:apply",
        "reports:export",
        "scanners:manage",
        "settings:manage",
        "users:manage",
        "backups:manage",
        "ai:use",
    },
    "security_engineer": {
        "projects:read",
        "projects:write",
        "scans:run",
        "scans:active",
        "vulnerabilities:read",
        "vulnerabilities:triage",
        "fixes:apply",
        "reports:export",
        "scanners:manage",
        "ai:use",
    },
    "auditor": {
        "projects:read",
        "vulnerabilities:read",
        "reports:export",
        "ai:use",
    },
    "viewer": {
        "projects:read",
        "vulnerabilities:read",
    },
}


@dataclass
class Actor:
    user_id: str
    username: str
    roles: list[str]
    permissions: set[str]
    is_local_default: bool = False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + pad)


def create_access_token(user_id: str, username: str, roles: list[str], secret: str, ttl_seconds: int = 28800) -> str:
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    now = int(time.time())
    payload = _b64url_encode(
        json.dumps(
            {
                "sub": user_id,
                "username": username,
                "roles": roles,
                "iat": now,
                "exp": now + ttl_seconds,
                "jti": generate_token(8),
            }
        ).encode("utf-8")
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url_encode(sig)}"


def verify_access_token(token: str, secret: str) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed token.")
    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    actual_sig = _b64url_decode(sig_b64)
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise ValueError("Invalid token signature.")
    payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    if int(payload.get("exp", 0)) < int(time.time()):
        raise ValueError("Token expired.")
    return payload


def permissions_for_roles(roles: list[str]) -> set[str]:
    perms: set[str] = set()
    for role in roles:
        perms |= ROLE_PERMISSIONS.get(role, set())
    return perms


def get_jwt_secret(settings: Settings) -> str:
    if settings.jwt_secret:
        return settings.jwt_secret
    key_file = settings.data_dir / ".jwt.key"
    if key_file.exists():
        return key_file.read_text(encoding="utf-8").strip()
    secret = generate_token(48)
    key_file.write_text(secret, encoding="utf-8")
    return secret


async def get_current_actor(request: Request, settings: Settings = Depends(get_settings)) -> Actor:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
        secret = get_jwt_secret(settings)
        try:
            payload = verify_access_token(token, secret)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid or expired authentication token: {exc}",
            ) from exc
        roles = payload.get("roles", ["viewer"])
        return Actor(
            user_id=payload["sub"],
            username=payload["username"],
            roles=roles,
            permissions=permissions_for_roles(roles),
            is_local_default=False,
        )

    if settings.auth_mode == "local_single_user":
        return Actor(
            user_id="local-operator",
            username="local-operator",
            roles=["super_admin"],
            permissions=permissions_for_roles(["super_admin"]),
            is_local_default=True,
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required in rbac_required mode.",
    )


def require_permission(permission: str) -> Callable:
    async def _checker(actor: Actor = Depends(get_current_actor)) -> Actor:
        if permission not in actor.permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required permission: {permission}",
            )
        return actor

    return _checker
