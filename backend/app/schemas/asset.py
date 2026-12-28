"""Asset management Pydantic schemas."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.logging import redact_sensitive_data
from app.models.asset import AssetCriticality, AssetEnvironment, AssetStatus, AssetType


class AssetCreate(BaseModel):
    """Payload for registering a monitored asset within an organization."""

    name: str = Field(min_length=2, max_length=255)
    asset_type: AssetType
    environment: AssetEnvironment = AssetEnvironment.PRODUCTION
    criticality: AssetCriticality = AssetCriticality.MEDIUM
    status: AssetStatus = AssetStatus.PENDING_CONNECTION
    identifier: str = Field(min_length=1, max_length=512)
    description: str | None = Field(default=None, max_length=2000)
    metadata_json: dict[str, Any] | None = None

    @field_validator("name", "identifier", mode="before")
    @classmethod
    def strip_required_strings(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value

    @field_validator("metadata_json")
    @classmethod
    def sanitize_metadata(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        """Redact any accidentally supplied secret keys before storage."""
        if value is None:
            return None
        sanitized = redact_sensitive_data(value)
        return sanitized if isinstance(sanitized, dict) else None


class AssetUpdate(BaseModel):
    """Payload for updating an existing asset."""

    name: str | None = Field(default=None, min_length=2, max_length=255)
    environment: AssetEnvironment | None = None
    criticality: AssetCriticality | None = None
    status: AssetStatus | None = None
    identifier: str | None = Field(default=None, min_length=1, max_length=512)
    description: str | None = Field(default=None, max_length=2000)
    metadata_json: dict[str, Any] | None = None

    @field_validator("name", "identifier", mode="before")
    @classmethod
    def strip_required_strings(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value

    @field_validator("metadata_json")
    @classmethod
    def sanitize_metadata(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        """Redact any accidentally supplied secret keys before storage."""
        if value is None:
            return None
        sanitized = redact_sensitive_data(value)
        return sanitized if isinstance(sanitized, dict) else None


class AssetResponse(BaseModel):
    """Public representation of a tenant-owned asset."""

    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    asset_type: AssetType
    environment: AssetEnvironment
    criticality: AssetCriticality
    status: AssetStatus
    identifier: str
    description: str | None
    metadata_json: dict[str, Any] | None
    last_seen_at: datetime | None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)
