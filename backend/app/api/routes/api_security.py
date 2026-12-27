"""Backend & API security registration, SSRF-checked header audit, and telemetry routes."""

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_org_membership, require_org_roles
from app.core.security import hash_token
from app.database.session import get_db
from app.models.asset import Asset, AssetCriticality, AssetEnvironment, AssetStatus, AssetType
from app.models.backend_service import BackendService, BackendServiceStatus
from app.models.membership import Membership, MembershipRole
from app.models.security_telemetry import EventSeverity, SecurityEvent, SecurityEventDomain
from app.schemas.api_security import (
    ApiTelemetryIngestRequest,
    BackendServiceCreate,
    BackendServiceCreatedResponse,
    BackendServiceResponse,
)
from app.schemas.database_security import SecurityEventResponse
from app.services.api_security import (
    audit_backend_service_headers,
    generate_service_ingest_key,
    process_api_telemetry_batch,
)
from app.services.audit import record_audit_event

router = APIRouter(tags=["api-security"])


def _to_service_response(service: BackendService, db: Session) -> BackendServiceResponse:
    asset_uuid: uuid.UUID | None = None
    if service.asset_id is not None:
        asset = db.get(Asset, service.asset_id)
        if asset is not None:
            asset_uuid = asset.uuid
    return BackendServiceResponse(
        id=service.uuid,
        asset_id=asset_uuid,
        name=service.name,
        base_url=service.base_url,
        environment=service.environment,
        framework=service.framework,
        ingest_key_prefix=service.ingest_key_prefix,
        status=service.status,
        request_volume_total=service.request_volume_total,
        auth_failures_total=service.auth_failures_total,
        security_posture_json=service.security_posture_json,
        last_telemetry_at=service.last_telemetry_at,
        created_at=service.created_at,
    )


@router.get("/organizations/{org_id}/api-services", response_model=list[BackendServiceResponse])
def list_backend_services(
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> list[BackendServiceResponse]:
    """List backend applications and APIs monitored for this tenant."""
    rows = db.scalars(
        select(BackendService)
        .where(BackendService.organization_id == membership.organization_id)
        .order_by(BackendService.created_at.desc())
    ).all()
    return [_to_service_response(row, db) for row in rows]


@router.post(
    "/organizations/{org_id}/api-services",
    response_model=BackendServiceCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_backend_service(
    payload: BackendServiceCreate,
    request: Request,
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.DEVELOPER,
        )
    ),
    db: Session = Depends(get_db),
) -> BackendServiceCreatedResponse:
    """Register a backend API and issue a one-time SDK telemetry ingest key."""
    env_enum = AssetEnvironment(payload.environment)
    asset = Asset(
        organization_id=membership.organization_id,
        name=payload.name.strip(),
        asset_type=AssetType.API,
        environment=env_enum,
        criticality=AssetCriticality.HIGH,
        status=AssetStatus.PENDING_CONNECTION,
        identifier=payload.base_url,
        description=f"{payload.framework} API monitored via RaktrixSecurityMiddleware.",
        created_by_user_id=membership.user_id,
    )
    db.add(asset)
    db.flush()

    raw_key, key_hash, key_prefix = generate_service_ingest_key()
    service = BackendService(
        organization_id=membership.organization_id,
        asset_id=asset.id,
        name=payload.name.strip(),
        base_url=payload.base_url,
        environment=payload.environment,
        framework=payload.framework.strip().lower(),
        ingest_key_hash=key_hash,
        ingest_key_prefix=key_prefix,
        status=BackendServiceStatus.AWAITING_TELEMETRY,
    )
    db.add(service)
    db.flush()

    record_audit_event(
        db,
        action="api_service.registered",
        resource_type="backend_service",
        resource_id=str(service.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"name": service.name, "framework": service.framework},
    )
    db.commit()
    db.refresh(service)
    base = _to_service_response(service, db)
    return BackendServiceCreatedResponse(**base.model_dump(), ingest_key=raw_key)


@router.post(
    "/organizations/{org_id}/api-services/{service_id}/audit-headers",
    response_model=BackendServiceResponse,
)
def run_service_header_audit(
    service_id: uuid.UUID,
    request: Request,
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.DEVELOPER,
            MembershipRole.SECURITY_ANALYST,
        )
    ),
    db: Session = Depends(get_db),
) -> BackendServiceResponse:
    """Audit security headers and CORS configuration with SSRF protection."""
    service = db.scalar(
        select(BackendService).where(
            BackendService.organization_id == membership.organization_id,
            BackendService.uuid == service_id,
        )
    )
    if service is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Backend service not found",
        )
    posture = audit_backend_service_headers(service)
    record_audit_event(
        db,
        action="api_service.headers_audited",
        resource_type="backend_service",
        resource_id=str(service.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"status": posture.get("status")},
    )
    db.commit()
    db.refresh(service)
    return _to_service_response(service, db)


@router.delete(
    "/organizations/{org_id}/api-services/{service_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_backend_service(
    service_id: uuid.UUID,
    request: Request,
    membership: Membership = Depends(require_org_roles(MembershipRole.OWNER, MembershipRole.ADMIN)),
    db: Session = Depends(get_db),
) -> Response:
    """Delete a monitored backend service."""
    service = db.scalar(
        select(BackendService).where(
            BackendService.organization_id == membership.organization_id,
            BackendService.uuid == service_id,
        )
    )
    if service is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Backend service not found",
        )
    record_audit_event(
        db,
        action="api_service.deleted",
        resource_type="backend_service",
        resource_id=str(service.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"name": service.name},
    )
    db.delete(service)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/organizations/{org_id}/api-services/events", response_model=list[SecurityEventResponse])
def list_api_security_events(
    severity: EventSeverity | None = None,
    search: str | None = Query(default=None, max_length=120),
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> list[SecurityEventResponse]:
    """List API security events detected by middleware or behavioral rules."""
    stmt = select(SecurityEvent).where(
        SecurityEvent.organization_id == membership.organization_id,
        SecurityEvent.source_domain == SecurityEventDomain.API,
    )
    if severity is not None:
        stmt = stmt.where(SecurityEvent.severity == severity)
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                SecurityEvent.title.ilike(pattern),
                SecurityEvent.event_type.ilike(pattern),
            )
        )
    rows = db.scalars(stmt.order_by(SecurityEvent.occurred_at.desc()).limit(100)).all()
    assets_by_id = {
        a.id: a.uuid
        for a in db.scalars(
            select(Asset).where(Asset.organization_id == membership.organization_id)
        ).all()
    }
    return [
        SecurityEventResponse(
            id=row.uuid,
            asset_id=assets_by_id.get(row.asset_id) if row.asset_id else None,
            source_domain=row.source_domain,
            event_type=row.event_type,
            severity=row.severity,
            detection_source=row.detection_source,
            title=row.title,
            description=row.description,
            actor=row.actor,
            source_ip=row.source_ip,
            raw_summary_redacted=row.raw_summary_redacted,
            investigation_status=row.investigation_status,
            occurred_at=row.occurred_at,
        )
        for row in rows
    ]


@router.post("/api-security/telemetry/ingest", status_code=status.HTTP_202_ACCEPTED)
def ingest_api_telemetry(
    payload: ApiTelemetryIngestRequest,
    x_raktrix_ingest_key: str = Header(..., alias="X-Raktrix-Ingest-Key"),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Receive sanitized runtime API telemetry from RaktrixSecurityMiddleware."""
    key_digest = hash_token(x_raktrix_ingest_key.strip())
    service = db.scalar(
        select(BackendService).where(BackendService.ingest_key_hash == key_digest)
    )
    if service is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid telemetry ingest key",
        )

    if service.asset_id is not None:
        asset = db.get(Asset, service.asset_id)
        if asset is not None:
            asset.status = AssetStatus.ACTIVE

    emitted = process_api_telemetry_batch(
        service,
        request_count=payload.request_count,
        auth_failures=payload.auth_failures,
        source_ip=payload.source_ip,
        actor=payload.actor,
        indicators=[item.model_dump() for item in payload.indicators],
    )
    for ev in emitted:
        db.add(ev)
    db.commit()
    return {
        "accepted": True,
        "service_id": str(service.uuid),
        "detections_created": len(emitted),
    }
