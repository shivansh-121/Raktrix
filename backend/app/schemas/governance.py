"""Pydantic schemas for Security Policies, Notifications, and Reports."""

import math
import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.governance import PolicyEnforcementMode, PolicyType

_FORBIDDEN_POLICY_CHARS = ("<", ">", "{", "}")


def _clean_policy_name(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    cleaned = value.strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in cleaned):
        raise ValueError("Policy name contains invalid control characters")
    if any(char in cleaned for char in _FORBIDDEN_POLICY_CHARS):
        raise ValueError("Policy name contains invalid formatted characters")
    return cleaned


def _validate_policy_config(value: dict[str, Any]) -> dict[str, Any]:
    """Keep rule configuration flat, bounded, and free of markup payloads."""
    if len(value) > 20:
        raise ValueError("Policy configuration has too many keys")
    for key, item in value.items():
        if not isinstance(key, str) or not key or len(key) > 64:
            raise ValueError("Policy configuration keys must be short strings")
        if any(ord(char) < 32 or ord(char) == 127 for char in key):
            raise ValueError("Policy configuration key contains control characters")
        if isinstance(item, (dict, list)) or item is None:
            raise ValueError("Policy configuration values must be flat scalars")
        if isinstance(item, str):
            if len(item) > 256 or any(char in item for char in _FORBIDDEN_POLICY_CHARS):
                raise ValueError("Policy configuration contains invalid formatted data")
            if any(ord(char) < 32 or ord(char) == 127 for char in item):
                raise ValueError("Policy configuration contains control characters")
        if isinstance(item, float) and not math.isfinite(item):
            raise ValueError("Policy configuration numbers must be finite")
    return value


class SecurityPolicyCreate(BaseModel):
    """Create a deterministic security policy."""

    name: str = Field(min_length=2, max_length=255)
    policy_type: PolicyType
    enabled: bool = True
    enforcement_mode: PolicyEnforcementMode = PolicyEnforcementMode.ALERT
    config_json: dict[str, Any] = Field(default_factory=dict)

    @field_validator("name", mode="before")
    @classmethod
    def clean_name(cls, value: Any) -> Any:
        return _clean_policy_name(value)

    @field_validator("config_json")
    @classmethod
    def validate_config(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _validate_policy_config(value)


class SecurityPolicyUpdate(BaseModel):
    """Update policy toggle, enforcement mode, or thresholds."""

    name: str | None = Field(default=None, min_length=2, max_length=255)
    enabled: bool | None = None
    enforcement_mode: PolicyEnforcementMode | None = None
    config_json: dict[str, Any] | None = None

    @field_validator("name", mode="before")
    @classmethod
    def clean_name(cls, value: Any) -> Any:
        return _clean_policy_name(value)

    @field_validator("config_json")
    @classmethod
    def validate_config(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        return _validate_policy_config(value) if value is not None else value


class SecurityPolicyResponse(BaseModel):
    """Public security policy record."""

    id: uuid.UUID
    name: str
    policy_type: PolicyType
    enabled: bool
    enforcement_mode: PolicyEnforcementMode
    config_json: dict[str, Any]
    integrity_verified: bool = True
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class NotificationResponse(BaseModel):
    """Tenant notification item."""

    id: uuid.UUID
    severity: str
    title: str
    message: str
    source_type: str
    source_id: str | None
    is_read: bool
    read_at: datetime | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class NotificationListResponse(BaseModel):
    """Notifications feed with unread counter."""

    unread_count: int
    items: list[NotificationResponse]
