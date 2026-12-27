"""Password hashing, password policy, and JWT token helpers."""

import hashlib
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from pwdlib import PasswordHash

from app.core.config import settings

password_hash = PasswordHash.recommended()

COMMON_PASSWORDS = frozenset(
    {
        "password",
        "password1",
        "password123",
        "12345678",
        "123456789",
        "qwerty123",
        "letmein1",
        "admin123",
        "welcome1",
        "iloveyou",
        "abc12345",
        "passw0rd",
    }
)
PASSWORD_SCORE_MAX = 5


def evaluate_password_strength(password: str) -> dict[str, Any]:
    """Score a candidate password from 0-5 and return actionable feedback."""
    checks = {
        "min_length": len(password) >= 8,
        "strong_length": len(password) >= 12,
        "uppercase": bool(re.search(r"[A-Z]", password)),
        "lowercase": bool(re.search(r"[a-z]", password)),
        "digit": bool(re.search(r"\d", password)),
        "symbol": bool(re.search(r"[^A-Za-z0-9]", password)),
        "no_control_chars": not any(ord(char) < 32 or ord(char) == 127 for char in password),
    }
    is_common = password.lower() in COMMON_PASSWORDS
    acceptable = all(
        checks[key] for key in ("min_length", "uppercase", "lowercase", "digit", "no_control_chars")
    ) and not is_common

    raw_score = sum(
        1
        for key in ("strong_length", "uppercase", "lowercase", "digit", "symbol")
        if checks[key]
    )
    if not checks["min_length"] or not checks["no_control_chars"] or is_common:
        score = min(raw_score, 1)
    else:
        score = raw_score

    if score <= 2:
        label = "weak"
    elif score == 3:
        label = "fair"
    elif score == 4:
        label = "good"
    else:
        label = "strong"

    suggestions: list[str] = []
    if not checks["min_length"]:
        suggestions.append("Use at least 8 characters")
    if not checks["strong_length"]:
        suggestions.append("Use 12 or more characters for a stronger password")
    if not checks["uppercase"]:
        suggestions.append("Add an uppercase letter")
    if not checks["lowercase"]:
        suggestions.append("Add a lowercase letter")
    if not checks["digit"]:
        suggestions.append("Add a numeric digit")
    if not checks["symbol"]:
        suggestions.append("Add a symbol such as ! @ # $ %")
    if is_common:
        suggestions.append("Avoid common or commonly breached passwords")
    if not checks["no_control_chars"]:
        suggestions.append("Remove control characters")

    return {
        "score": score,
        "max_score": PASSWORD_SCORE_MAX,
        "label": label,
        "acceptable": acceptable,
        "is_common": is_common,
        "checks": checks,
        "suggestions": suggestions,
    }


def validate_password_strength(password: str) -> str:
    """Enforce baseline password complexity requirements."""
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long")
    if len(password) > 128:
        raise ValueError("Password must not exceed 128 characters")
    if any(ord(char) < 32 or ord(char) == 127 for char in password):
        raise ValueError("Password contains invalid control characters")
    if not re.search(r"[A-Z]", password):
        raise ValueError("Password must include at least one uppercase letter")
    if not re.search(r"[a-z]", password):
        raise ValueError("Password must include at least one lowercase letter")
    if not re.search(r"\d", password):
        raise ValueError("Password must include at least one digit")
    if password.lower() in COMMON_PASSWORDS:
        raise ValueError("Password is too common or commonly breached")
    return password


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against a stored Argon2 hash."""
    return password_hash.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return password_hash.hash(password)


def hash_token(token: str) -> str:
    """Compute a deterministic SHA-256 hex digest for storing refresh tokens."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_access_token(
    subject: str | uuid.UUID,
    expires_delta: timedelta | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """Create a short-lived signed JWT access token."""
    now = datetime.now(timezone.utc)
    expire = now + (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    payload: dict[str, Any] = {
        "sub": str(subject),
        "type": "access",
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": expire,
    }
    if extra_claims:
        payload.update(extra_claims)

    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_refresh_token(
    subject: str | uuid.UUID,
    family_id: str | None = None,
    expires_delta: timedelta | None = None,
) -> tuple[str, str, str, datetime]:
    """Create a rotated refresh token and return (token, jti, family_id, expires_at)."""
    now = datetime.now(timezone.utc)
    expire = now + (
        expires_delta
        if expires_delta is not None
        else timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    )
    jti = str(uuid.uuid4())
    resolved_family = family_id or str(uuid.uuid4())
    payload: dict[str, Any] = {
        "sub": str(subject),
        "type": "refresh",
        "jti": jti,
        "family": resolved_family,
        "iat": now,
        "exp": expire,
    }
    token = jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    return token, jti, resolved_family, expire


def decode_token(token: str, expected_type: str = "access") -> dict[str, Any]:
    """Decode a JWT and validate its token type claim."""
    payload = jwt.decode(
        token,
        settings.SECRET_KEY,
        algorithms=[settings.ALGORITHM],
    )
    if payload.get("type") != expected_type:
        raise jwt.InvalidTokenError("Unexpected token type")
    return payload
