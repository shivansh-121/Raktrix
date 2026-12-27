"""Security overview and module readiness Pydantic schemas."""

import uuid
from datetime import datetime

from pydantic import BaseModel

from app.models.asset import AssetCriticality, AssetType
from app.schemas.audit import AuditLogResponse


class AssetTypeBreakdown(BaseModel):
    """Asset count grouped by asset category."""

    asset_type: AssetType
    count: int
    active_count: int


class CriticalityBreakdown(BaseModel):
    """Asset count grouped by security criticality."""

    criticality: AssetCriticality
    count: int


class ModuleStatusItem(BaseModel):
    """Honest operational readiness of each platform security module."""

    key: str
    name: str
    phase: str
    status: str
    summary: str


class ThreatActivityPoint(BaseModel):
    """Real daily bucketed count of security events and audit activity."""

    date: str
    security_events: int
    audit_events: int


class OverviewResponse(BaseModel):
    """Live overview payload computed strictly from persistent state."""

    organization_id: uuid.UUID
    organization_name: str
    security_posture_label: str
    total_assets: int
    active_assets: int
    critical_vulnerabilities: int
    high_vulnerabilities: int
    open_incidents: int
    resolved_incidents: int
    last_scan_at: datetime | None
    assets_by_type: list[AssetTypeBreakdown]
    assets_by_criticality: list[CriticalityBreakdown]
    threat_activity: list[ThreatActivityPoint]
    recent_events: list[AuditLogResponse]
    modules: list[ModuleStatusItem]
