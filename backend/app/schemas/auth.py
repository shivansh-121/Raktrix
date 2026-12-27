"""Authentication and user Pydantic schemas."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.core.security import validate_password_strength

_FORMATTED_CHARACTERS = ("<", ">", "{", "}")


def _reject_untrusted_formatting(value: str) -> None:
    """Reject markup, template, and control characters in identity fields."""
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("Input contains invalid control characters")
    if any(char in value for char in _FORMATTED_CHARACTERS):
        raise ValueError("Input contains invalid formatted characters")


class UserCreate(BaseModel):
    """Payload for registering a new user."""

    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    full_name: str | None = Field(default=None, max_length=255)

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        _reject_untrusted_formatting(cleaned)
        return cleaned

    @field_validator("password")
    @classmethod
    def check_password_strength(cls, value: str) -> str:
        """Enforce baseline complexity requirements."""
        return validate_password_strength(value)


class UserLogin(BaseModel):
    """JSON payload for user login."""

    email: EmailStr
    password: str = Field(min_length=8, max_length=128)

    @field_validator("password")
    @classmethod
    def reject_control_characters(cls, value: str) -> str:
        if any(ord(char) < 32 for char in value):
            raise ValueError("Password contains invalid control characters")
        return value


class PasswordEvaluationRequest(BaseModel):
    """Candidate password submitted for strength evaluation only (never stored)."""

    password: str = Field(min_length=1, max_length=128)

    @field_validator("password")
    @classmethod
    def reject_control_characters(cls, value: str) -> str:
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("Password contains invalid control characters")
        return value


class PasswordEvaluationResponse(BaseModel):
    """Password strength score and actionable feedback."""

    score: int
    max_score: int
    label: str
    acceptable: bool
    is_common: bool
    checks: dict[str, bool]
    suggestions: list[str]


class UserResponse(BaseModel):
    """Public representation of a user account exposing UUID identity."""

    id: uuid.UUID = Field(validation_alias="uuid")
    email: EmailStr
    full_name: str | None
    is_active: bool
    two_factor_enabled: bool
    last_login_at: datetime | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)


class TokenPairResponse(BaseModel):
    """Access and refresh JWT pair returned upon login or rotation."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class AuthResponse(BaseModel):
    """Password login result, either tokens or a 2FA challenge."""

    access_token: str | None = None
    refresh_token: str | None = None
    token_type: str = "bearer"
    expires_in: int | None = None
    challenge_id: uuid.UUID | None = None
    requires_2fa: bool = False


class EmailOtpVerify(BaseModel):
    challenge_id: uuid.UUID
    code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class TwoFactorUpdate(BaseModel):
    enabled: bool
    password: str = Field(min_length=8, max_length=128)

    @field_validator("password")
    @classmethod
    def reject_control_characters(cls, value: str) -> str:
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("Password contains invalid control characters")
        return value


class RefreshTokenRequest(BaseModel):
    """Payload for rotating a refresh token."""

    refresh_token: str = Field(min_length=16)


class LogoutRequest(BaseModel):
    """Optional refresh token payload for explicit session revocation."""

    refresh_token: str | None = None


class TokenPayload(BaseModel):
    """Validated claims extracted from a JWT token."""

    sub: str | None = None
    type: str | None = None
    jti: str | None = None
