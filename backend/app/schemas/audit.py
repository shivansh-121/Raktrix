"""Audit log Pydantic schemas."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.models.audit_log import AuditStatus


class AuditLogResponse(BaseModel):
    """Public audit event representation."""

    id: uuid.UUID
    organization_id: uuid.UUID | None
    actor_email: str | None
    action: str
    resource_type: str
    resource_id: str | None
    status: AuditStatus
    severity: str
    ip_address: str | None
    details_json: dict[str, Any] | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class PaginatedAuditLogsResponse(BaseModel):
    """Paginated list of tenant audit logs."""

    items: list[AuditLogResponse]
    total: int
    limit: int
    offset: int
