"""Security helpers: secret redaction, evidence sanitization, and safe path resolution."""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from app.core.exceptions import PathSecurityError

REDACTED = "[REDACTED]"

# Patterns covering common credential headers, query keys, and API tokens.
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)(authorization\s*:\s*(?:bearer|basic|token)\s+)[^\s,;\"']+",
    ),
    re.compile(
        r"(?i)((?:x-apikey|x-api-key|api_key|apikey|access_token|refresh_token|"
        r"secret_key|password|passwd|sessionid|set-cookie|cookie)\s*[:=]\s*)([^\s;&,\"']+)",
    ),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
    re.compile(r"\bAQ\.[0-9A-Za-z\-_]{20,}\b"),
    re.compile(r"\bsk-[0-9A-Za-z]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b"),
)

_SENSITIVE_FIELD_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-apikey",
        "x-api-key",
        "api_key",
        "apikey",
        "secret",
        "secret_key",
        "password",
        "passwd",
        "token",
        "access_token",
        "refresh_token",
        "session",
        "sessionid",
        "csrf_token",
        "x-csrf-token",
    }
)

_RUNTIME_SECRETS: set[str] = set()


def register_runtime_secret(value: str | None) -> None:
    """Register a runtime secret so log filters and sanitizers always redact it."""
    if value and len(value.strip()) >= 6:
        _RUNTIME_SECRETS.add(value.strip())


def clear_runtime_secrets() -> None:
    """Clear registered runtime secrets (primarily for test isolation)."""
    _RUNTIME_SECRETS.clear()


def redact_secrets(text: str, extra_secrets: Iterable[str] | None = None) -> str:
    """Redact credentials, cookies, tokens, and registered secrets from text."""
    if not text:
        return text

    sanitized = text
    secrets_to_scrub = set(_RUNTIME_SECRETS)
    if extra_secrets:
        for item in extra_secrets:
            if item and len(item.strip()) >= 6:
                secrets_to_scrub.add(item.strip())

    for secret in secrets_to_scrub:
        if secret in sanitized:
            sanitized = sanitized.replace(secret, REDACTED)

    for pattern in _SECRET_PATTERNS:
        if pattern.groups == 2:
            sanitized = pattern.sub(rf"\1{REDACTED}", sanitized)
        elif pattern.groups == 1:
            sanitized = pattern.sub(rf"\1{REDACTED}", sanitized)
        else:
            sanitized = pattern.sub(REDACTED, sanitized)

    return sanitized


def sanitize_evidence(
    data: Any,
    *,
    max_len: int = 400,
    extra_secrets: Iterable[str] | None = None,
) -> Any:
    """Sanitize structured finding evidence: strip secret fields and bound snippet lengths."""
    if data is None:
        return None
    if isinstance(data, str):
        cleaned = redact_secrets(data, extra_secrets=extra_secrets)
        if len(cleaned) > max_len:
            return cleaned[:max_len] + "...[truncated]"
        return cleaned
    if isinstance(data, (int, float, bool)):
        return data
    if isinstance(data, dict):
        result: dict[str, Any] = {}
        for key, value in data.items():
            key_str = str(key)
            if key_str.lower() in _SENSITIVE_FIELD_NAMES:
                result[key_str] = REDACTED
            else:
                result[key_str] = sanitize_evidence(
                    value, max_len=max_len, extra_secrets=extra_secrets
                )
        return result
    if isinstance(data, (list, tuple, set)):
        items = list(data)[:50]
        return [
            sanitize_evidence(item, max_len=max_len, extra_secrets=extra_secrets)
            for item in items
        ]
    return sanitize_evidence(str(data), max_len=max_len, extra_secrets=extra_secrets)


def safe_join_path(base_dir: Path, filename: str) -> Path:
    """Resolve a user-supplied filename safely inside base_dir, blocking path traversal."""
    if not filename or "\x00" in filename:
        raise PathSecurityError("Invalid filename.")
    if Path(filename).is_absolute() or "/" in filename or "\\" in filename:
        raise PathSecurityError("Subdirectories and absolute paths are not permitted.")
    if filename in {".", ".."} or ".." in filename:
        raise PathSecurityError("Path traversal sequence detected.")

    base_resolved = base_dir.resolve()
    candidate = (base_resolved / filename).resolve()
    try:
        candidate.relative_to(base_resolved)
    except ValueError as exc:
        raise PathSecurityError("Resolved path escapes base directory.") from exc
    return candidate
