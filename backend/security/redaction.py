"""Secret and sensitive data redaction utilities."""

from __future__ import annotations

import re

REDACTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,255}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b")),
    ("Stripe Secret Key", re.compile(r"\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,128}\b")),
    ("OpenAI Key", re.compile(r"\bsk-[A-Za-z0-9\-_]{20,160}\b")),
    ("Anthropic Key", re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{20,160}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,100}\b")),
    ("JWT Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    (
        "Private Key Block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
    ),
    (
        "DB Connection Password",
        re.compile(r"((?:postgres|postgresql|mysql|mongodb|redis|mssql)(?:\+\w+)?://[^:\s/]+:)([^@\s]+)(@)"),
    ),
    (
        "Bearer / Authorization Header",
        re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)([A-Za-z0-9\-\._~\+\/]+=*)"),
    ),
    (
        "Generic Secret Assignment",
        re.compile(
            r"(?i)(\b(?:password|passwd|secret|api_key|apikey|service_role_key|private_key|access_token|refresh_token|client_secret)\b\s*[:=]\s*['\"])([^'\"]{6,})(['\"])"
        ),
    ),
]


def mask_value(val: str) -> str:
    if len(val) <= 6:
        return "***REDACTED***"
    return f"{val[:3]}***REDACTED***{val[-2:]}"


def redact_secrets(text: str) -> str:
    """Redact credentials, tokens, keys, and passwords from text before persistence or display."""
    if not text:
        return text
    out = text
    for name, pattern in REDACTION_PATTERNS:
        if name == "Private Key Block":
            out = pattern.sub("[REDACTED PRIVATE KEY BLOCK]", out)
        elif name == "DB Connection Password":
            out = pattern.sub(r"\1***REDACTED***\3", out)
        elif name == "Bearer / Authorization Header":
            out = pattern.sub(r"\1***REDACTED***", out)
        elif name == "Generic Secret Assignment":
            out = pattern.sub(r"\1***REDACTED***\3", out)
        else:
            out = pattern.sub(lambda m: mask_value(m.group(0)), out)
    return out
