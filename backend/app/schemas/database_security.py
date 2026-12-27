"""Pydantic schemas for database monitoring and runtime security events."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.security_telemetry import (
    DatabaseConnectionStatus,
    DatabaseEngine,
    EventSeverity,
    InvestigationStatus,
    SecurityEventDomain,
)
from app.services.db_security import validate_credential_ref_safe


class DatabaseConnectionCreate(BaseModel):
    """Register a monitored database using secret references only."""

    name: str = Field(min_length=2, max_length=255)
    engine: DatabaseEngine = DatabaseEngine.POSTGRESQL
    host: str = Field(min_length=1, max_length=255)
    port: int = Field(default=5432, ge=1, le=65535)
    database_name: str = Field(min_length=1, max_length=120)
    readonly_username: str = Field(min_length=1, max_length=120)
    ssl_mode: str = Field(default="require", max_length=40)
    credential_ref: str = Field(
        default="agent-local://postgres/readonly",
        min_length=4,
        max_length=255,
    )
    monitoring_mode: str = Field(default="customer_agent", pattern=r"^(customer_agent|control_plane_probe)$")

    @field_validator("credential_ref")
    @classmethod
    def reject_raw_secrets(cls, value: str) -> str:
        return validate_credential_ref_safe(value)


class DatabaseConnectionResponse(BaseModel):
    """Public database monitoring record (zero credentials exposed)."""

    id: uuid.UUID
    asset_id: uuid.UUID | None
    name: str
    engine: DatabaseEngine
    host: str
    port: int
    database_name: str
    readonly_username: str
    ssl_mode: str
    credential_ref: str
    monitoring_mode: str
    status: DatabaseConnectionStatus
    health_summary_json: dict[str, Any] | None
    last_checked_at: datetime | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class DatabaseAuditTelemetryItem(BaseModel):
    """Single PostgreSQL audit event submitted for deterministic threat analysis."""

    event_kind: str = Field(default="query", max_length=60)
    query_text: str | None = Field(default=None, max_length=4000)
    db_user: str | None = Field(default=None, max_length=120)
    client_ip: str | None = Field(default=None, max_length=64)
    rows_returned: int = Field(default=0, ge=0)
    failed_attempts: int = Field(default=0, ge=0)
    sqlstate: str | None = Field(default=None, max_length=16)
    occurred_at: datetime | None = None


class DatabaseAuditIngestRequest(BaseModel):
    """Batch of PostgreSQL audit/query events."""

    events: list[DatabaseAuditTelemetryItem] = Field(min_length=1, max_length=100)


class SecurityEventResponse(BaseModel):
    """Public normalized SecurityEvent record."""

    id: uuid.UUID
    asset_id: uuid.UUID | None
    source_domain: SecurityEventDomain
    event_type: str
    severity: EventSeverity
    detection_source: str
    title: str
    description: str
    actor: str | None
    source_ip: str | None
    raw_summary_redacted: dict[str, Any] | None
    investigation_status: InvestigationStatus
    occurred_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SecurityEventStatusUpdate(BaseModel):
    """Update triage state of a security event."""

    investigation_status: InvestigationStatus
