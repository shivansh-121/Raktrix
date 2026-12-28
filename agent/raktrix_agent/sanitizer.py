"""Local finding sanitization ensuring raw secrets and source code never leave customer infra."""

import re
from typing import Any

_SECRET_SNIPPET_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\b(ghp|gho|ghu|ghs)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(postgres|mysql|mongodb|redis)://[^/\s:@]+:[^/\s@]+@[^\s]+", re.IGNORECASE),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
)

_FORBIDDEN_OUTBOUND_KEYS = {
    "raw_source",
    "source_code",
    "raw_secret",
    "secret",
    "database_password",
    "private_key",
    "password",
    "db_dsn",
}


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, str):
        text = value
        for pattern in _SECRET_SNIPPET_PATTERNS:
            text = pattern.sub("[REDACTED_LOCAL_SECRET]", text)
        return text
    if isinstance(value, dict):
        return {
            str(key): _sanitize_value(nested)
            for key, nested in value.items()
            if str(key).lower() not in _FORBIDDEN_OUTBOUND_KEYS
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(nested) for nested in value]
    return value


def sanitize_outbound_finding(item: dict[str, Any]) -> dict[str, Any]:
    """Strip forbidden local fields and redact credential strings before cloud upload."""
    if not isinstance(item, dict):
        return {}
    cleaned: dict[str, Any] = {}
    for key, value in item.items():
        if not isinstance(key, str) or key.lower() in _FORBIDDEN_OUTBOUND_KEYS:
            continue
        cleaned[key] = _sanitize_value(value)
    return cleaned
