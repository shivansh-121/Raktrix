"""Security overview, module readiness, and tenant-scoped audit log routes."""

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_org_membership, require_org_roles
from app.core.config import settings
from app.database.session import get_db
from app.models.asset import Asset, AssetCriticality, AssetStatus, AssetType
from app.models.audit_log import AuditLog, AuditStatus
from app.models.incident import Incident, IncidentStatus
from app.models.membership import Membership, MembershipRole
from app.models.security_telemetry import SecurityEvent
from app.models.vulnerability import (
    ScanRun,
    Vulnerability,
    VulnerabilitySeverity,
    VulnerabilityStatus,
)
from app.scanners.runner import get_scanner_availability
from app.services.github_service import github_app_configured
from app.schemas.audit import AuditLogResponse, PaginatedAuditLogsResponse
from app.schemas.dashboard import (
    AssetTypeBreakdown,
    CriticalityBreakdown,
    ModuleStatusItem,
    OverviewResponse,
    ThreatActivityPoint,
)

router = APIRouter(prefix="/organizations/{org_id}", tags=["overview"])


def _build_module_statuses() -> list[ModuleStatusItem]:
    scanners = get_scanner_availability()
    available_scanners = [name for name, info in scanners.items() if info["available"]]
    github_configured = github_app_configured()
    github_summary = (
        f"Local scanner binaries detected: {', '.join(available_scanners)}."
        if available_scanners
        else "No local scanner binaries detected on PATH."
    )
    if not github_configured:
        github_summary += (
            " GitHub App credentials (GITHUB_APP_ID + GITHUB_APP_PRIVATE_KEY) awaiting configuration."
        )

    ai_status = "configured" if settings.AI_PROVIDER != "none" else "awaiting_configuration"
    return [
        ModuleStatusItem(
            key="control_plane",
            name="Control Plane, RBAC & Assets",
            phase="Phase 1",
            status="active",
            summary="Multi-tenant authentication, RBAC, asset inventory, and audit logging active.",
        ),
        ModuleStatusItem(
            key="github_security",
            name="GitHub App, Gitleaks, Semgrep & Trivy",
            phase="Phase 2",
            status="active" if (available_scanners or github_configured) else "awaiting_configuration",
            summary=github_summary,
        ),
        ModuleStatusItem(
            key="database_security",
            name="PostgreSQL Audit & Anomaly Monitoring",
            phase="Phase 3",
            status="active",
            summary="Read-only PostgreSQL probe and deterministic audit threat detection active.",
        ),
        ModuleStatusItem(
            key="api_security",
            name="Backend API Telemetry Middleware",
            phase="Phase 4",
            status="active",
            summary="RaktrixSecurityMiddleware telemetry ingestion and SSRF-safe header audit active.",
        ),
        ModuleStatusItem(
            key="ai_security",
            name="AI Guardrails & Threat Intelligence Engine",
            phase="Phase 5",
            status="active" if settings.AI_PROVIDER != "none" else "awaiting_configuration",
            summary="Deterministic AI guardrails and threat correlation active; external LLM optional.",
        ),
        ModuleStatusItem(
            key="hybrid_agent",
            name="Customer-Side Security Agent",
            phase="Phase 6",
            status="active",
            summary="Revocable enrollment, Ed25519 signed configs, and sanitized agent ingestion active.",
        ),
    ]


@router.get("/overview", response_model=OverviewResponse)
def get_organization_overview(
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> OverviewResponse:
    """Return real overview metrics derived solely from persistent database state."""
    org = membership.organization
    assets = db.scalars(select(Asset).where(Asset.organization_id == org.id)).all()

    type_counts: dict[AssetType, tuple[int, int]] = {t: (0, 0) for t in AssetType}
    crit_counts: dict[AssetCriticality, int] = {c: 0 for c in AssetCriticality}
    active_assets = 0

    for asset in assets:
        total_t, active_t = type_counts[asset.asset_type]
        is_active = asset.status == AssetStatus.ACTIVE
        if is_active:
            active_assets += 1
        type_counts[asset.asset_type] = (total_t + 1, active_t + (1 if is_active else 0))
        crit_counts[asset.criticality] += 1

    critical_vulns = db.scalar(
        select(func.count(Vulnerability.id)).where(
            Vulnerability.organization_id == org.id,
            Vulnerability.severity == VulnerabilitySeverity.CRITICAL,
            Vulnerability.status.in_([VulnerabilityStatus.OPEN, VulnerabilityStatus.IN_REVIEW]),
        )
    ) or 0
    high_vulns = db.scalar(
        select(func.count(Vulnerability.id)).where(
            Vulnerability.organization_id == org.id,
            Vulnerability.severity == VulnerabilitySeverity.HIGH,
            Vulnerability.status.in_([VulnerabilityStatus.OPEN, VulnerabilityStatus.IN_REVIEW]),
        )
    ) or 0

    total_vulns = db.scalar(
        select(func.count(Vulnerability.id)).where(
            Vulnerability.organization_id == org.id,
            Vulnerability.status.in_([VulnerabilityStatus.OPEN, VulnerabilityStatus.IN_REVIEW]),
        )
    ) or 0
    total_scans = db.scalar(
        select(func.count(ScanRun.id)).where(ScanRun.organization_id == org.id)
    ) or 0
    last_scan_at = db.scalar(
        select(func.max(ScanRun.completed_at)).where(ScanRun.organization_id == org.id)
    )
    open_incidents = db.scalar(
        select(func.count(Incident.id)).where(
            Incident.organization_id == org.id,
            Incident.status.in_([IncidentStatus.ACTIVE, IncidentStatus.INVESTIGATING]),
        )
    ) or 0
    resolved_incidents = db.scalar(
        select(func.count(Incident.id)).where(
            Incident.organization_id == org.id,
            Incident.status == IncidentStatus.RESOLVED,
        )
    ) or 0

    if critical_vulns > 0:
        posture_label = f"Action Required ({critical_vulns} Critical)"
    elif high_vulns > 0 or open_incidents > 0:
        posture_label = f"Elevated Risk ({high_vulns} High, {open_incidents} Open Incidents)"
    elif total_scans == 0 and total_vulns == 0:
        posture_label = "Awaiting Initial Scans"
    else:
        posture_label = "Healthy — 0 Open Critical/High"

    recent_logs = db.scalars(
        select(AuditLog)
        .where(AuditLog.organization_id == org.id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(8)
    ).all()

    # Build 7-day real threat & audit activity series
    today = datetime.now(timezone.utc).date()
    day_buckets: dict[str, list[int]] = {
        (today - timedelta(days=offset)).isoformat(): [0, 0]
        for offset in range(6, -1, -1)
    }
    cutoff_dt = datetime.now(timezone.utc) - timedelta(days=7)
    sec_events_week = db.scalars(
        select(SecurityEvent).where(
            SecurityEvent.organization_id == org.id,
            SecurityEvent.occurred_at >= cutoff_dt,
        )
    ).all()
    for ev in sec_events_week:
        day_key = ev.occurred_at.date().isoformat()
        if day_key in day_buckets:
            day_buckets[day_key][0] += 1

    audit_events_week = db.scalars(
        select(AuditLog).where(
            AuditLog.organization_id == org.id,
            AuditLog.created_at >= cutoff_dt,
        )
    ).all()
    for log_item in audit_events_week:
        day_key = log_item.created_at.date().isoformat()
        if day_key in day_buckets:
            day_buckets[day_key][1] += 1

    threat_activity = [
        ThreatActivityPoint(
            date=day_str,
            security_events=counts[0],
            audit_events=counts[1],
        )
        for day_str, counts in day_buckets.items()
    ]

    recent_events = [
        AuditLogResponse(
            id=entry.uuid,
            organization_id=org.uuid,
            actor_email=entry.actor_email,
            action=entry.action,
            resource_type=entry.resource_type,
            resource_id=entry.resource_id,
            status=entry.status,
            severity=entry.severity,
            ip_address=entry.ip_address,
            details_json=entry.details_json,
            created_at=entry.created_at,
        )
        for entry in recent_logs
    ]

    return OverviewResponse(
        organization_id=org.uuid,
        organization_name=org.name,
        security_posture_label=posture_label,
        total_assets=len(assets),
        active_assets=active_assets,
        critical_vulnerabilities=critical_vulns,
        high_vulnerabilities=high_vulns,
        open_incidents=open_incidents,
        resolved_incidents=resolved_incidents,
        last_scan_at=last_scan_at,
        assets_by_type=[
            AssetTypeBreakdown(
                asset_type=asset_type,
                count=counts[0],
                active_count=counts[1],
            )
            for asset_type, counts in type_counts.items()
        ],
        assets_by_criticality=[
            CriticalityBreakdown(criticality=crit, count=count)
            for crit, count in crit_counts.items()
        ],
        threat_activity=threat_activity,
        recent_events=recent_events,
        modules=_build_module_statuses(),
    )


@router.get("/modules/status", response_model=list[ModuleStatusItem])
def get_module_statuses(
    _membership: Membership = Depends(get_org_membership),
) -> list[ModuleStatusItem]:
    """Return honest operational status of each Raktrix security module."""
    return _build_module_statuses()


@router.get("/audit-logs", response_model=PaginatedAuditLogsResponse)
def list_audit_logs(
    action: str | None = Query(default=None, max_length=120),
    audit_status: AuditStatus | None = Query(default=None, alias="status"),
    search: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.SECURITY_ANALYST,
        )
    ),
    db: Session = Depends(get_db),
) -> PaginatedAuditLogsResponse:
    """Return paginated tenant audit logs (Owner, Admin, or Security Analyst)."""
    org = membership.organization
    filters = [AuditLog.organization_id == org.id]
    if action:
        filters.append(AuditLog.action.ilike(f"%{action.strip()}%"))
    if audit_status is not None:
        filters.append(AuditLog.status == audit_status)
    if search:
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                AuditLog.action.ilike(pattern),
                AuditLog.actor_email.ilike(pattern),
                AuditLog.resource_type.ilike(pattern),
                AuditLog.resource_id.ilike(pattern),
            )
        )

    total = db.scalar(select(func.count(AuditLog.id)).where(*filters)) or 0
    rows = db.scalars(
        select(AuditLog)
        .where(*filters)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()

    items = [
        AuditLogResponse(
            id=row.uuid,
            organization_id=org.uuid,
            actor_email=row.actor_email,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            status=row.status,
            severity=row.severity,
            ip_address=row.ip_address,
            details_json=row.details_json,
            created_at=row.created_at,
        )
        for row in rows
    ]
    return PaginatedAuditLogsResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/audit-logs/{log_id}", response_model=AuditLogResponse)
def get_audit_log(
    log_id: uuid.UUID,
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.SECURITY_ANALYST,
        )
    ),
    db: Session = Depends(get_db),
) -> AuditLogResponse:
    """Return one tenant-scoped audit log with its complete sanitized payload."""
    org = membership.organization
    row = db.scalar(
        select(AuditLog).where(
            AuditLog.uuid == log_id,
            AuditLog.organization_id == org.id,
        )
    )
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Audit log not found",
        )

    return AuditLogResponse(
        id=row.uuid,
        organization_id=org.uuid,
        actor_email=row.actor_email,
        action=row.action,
        resource_type=row.resource_type,
        resource_id=row.resource_id,
        status=row.status,
        severity=row.severity,
        ip_address=row.ip_address,
        details_json=row.details_json,
        created_at=row.created_at,
    )
