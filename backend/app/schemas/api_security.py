"""Pydantic schemas for backend services and API security telemetry."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.backend_service import BackendServiceStatus


class BackendServiceCreate(BaseModel):
    """Register a backend API or microservice."""

    name: str = Field(min_length=2, max_length=255)
    base_url: str = Field(min_length=8, max_length=512)
    environment: str = Field(default="production", pattern=r"^(production|staging|development)$")
    framework: str = Field(default="fastapi", max_length=60)

    @field_validator("base_url")
    @classmethod
    def check_url_format(cls, value: str) -> str:
        cleaned = value.strip()
        if not (cleaned.startswith("https://") or cleaned.startswith("http://")):
            raise ValueError("base_url must begin with http:// or https://")
        return cleaned.rstrip("/")


class BackendServiceResponse(BaseModel):
    """Public monitored backend service representation."""

    id: uuid.UUID
    asset_id: uuid.UUID | None
    name: str
    base_url: str
    environment: str
    framework: str
    ingest_key_prefix: str
    status: BackendServiceStatus
    request_volume_total: int
    auth_failures_total: int
    security_posture_json: dict[str, Any] | None
    last_telemetry_at: datetime | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class BackendServiceCreatedResponse(BackendServiceResponse):
    """Returned once upon creation or key rotation with raw SDK ingest key."""

    ingest_key: str


class ApiTelemetryIndicator(BaseModel):
    """Single behavioral or input-validation indicator emitted by middleware."""

    kind: str = Field(min_length=2, max_length=80)
    severity: str | None = None
    method: str = Field(default="GET", max_length=16)
    path: str = Field(default="/", max_length=512)
    status_code: int | None = None
    count: int | None = None


class ApiTelemetryIngestRequest(BaseModel):
    """Sanitized API security telemetry payload from RaktrixSecurityMiddleware."""

    request_count: int = Field(default=1, ge=0, le=100000)
    auth_failures: int = Field(default=0, ge=0, le=100000)
    source_ip: str | None = Field(default=None, max_length=64)
    actor: str | None = Field(default=None, max_length=255)
    indicators: list[ApiTelemetryIndicator] = Field(default_factory=list, max_length=200)
