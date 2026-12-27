"""Database security monitoring and event triage routes."""

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_org_membership, require_org_roles
from app.database.session import get_db
from app.models.asset import Asset, AssetCriticality, AssetEnvironment, AssetStatus, AssetType
from app.models.membership import Membership, MembershipRole
from app.models.security_telemetry import (
    DatabaseConnection,
    DatabaseConnectionStatus,
    EventSeverity,
    InvestigationStatus,
    SecurityEvent,
    SecurityEventDomain,
)
from app.schemas.database_security import (
    DatabaseAuditIngestRequest,
    DatabaseConnectionCreate,
    DatabaseConnectionResponse,
    SecurityEventResponse,
    SecurityEventStatusUpdate,
)
from app.services.audit import record_audit_event
from app.services.db_security import (
    evaluate_database_telemetry_event,
    probe_database_connection,
)

router = APIRouter(tags=["database-security"])


def _to_db_conn_response(conn: DatabaseConnection, db: Session) -> DatabaseConnectionResponse:
    asset_uuid: uuid.UUID | None = None
    if conn.asset_id is not None:
        asset = db.get(Asset, conn.asset_id)
        if asset is not None:
            asset_uuid = asset.uuid
    return DatabaseConnectionResponse(
        id=conn.uuid,
        asset_id=asset_uuid,
        name=conn.name,
        engine=conn.engine,
        host=conn.host,
        port=conn.port,
        database_name=conn.database_name,
        readonly_username=conn.readonly_username,
        ssl_mode=conn.ssl_mode,
        credential_ref=conn.credential_ref,
        monitoring_mode=conn.monitoring_mode,
        status=conn.status,
        health_summary_json=conn.health_summary_json,
        last_checked_at=conn.last_checked_at,
        created_at=conn.created_at,
    )


def _to_sec_event_response(event: SecurityEvent, db: Session) -> SecurityEventResponse:
    asset_uuid: uuid.UUID | None = None
    if event.asset_id is not None:
        asset = db.get(Asset, event.asset_id)
        if asset is not None:
            asset_uuid = asset.uuid
    return SecurityEventResponse(
        id=event.uuid,
        asset_id=asset_uuid,
        source_domain=event.source_domain,
        event_type=event.event_type,
        severity=event.severity,
        detection_source=event.detection_source,
        title=event.title,
        description=event.description,
        actor=event.actor,
        source_ip=event.source_ip,
        raw_summary_redacted=event.raw_summary_redacted,
        investigation_status=event.investigation_status,
        occurred_at=event.occurred_at,
    )


@router.get("/organizations/{org_id}/databases", response_model=list[DatabaseConnectionResponse])
def list_database_connections(
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> list[DatabaseConnectionResponse]:
    """List monitored database connections without exposing credentials."""
    rows = db.scalars(
        select(DatabaseConnection)
        .where(DatabaseConnection.organization_id == membership.organization_id)
        .order_by(DatabaseConnection.created_at.desc())
    ).all()
    return [_to_db_conn_response(row, db) for row in rows]


@router.post(
    "/organizations/{org_id}/databases",
    response_model=DatabaseConnectionResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_database_connection(
    payload: DatabaseConnectionCreate,
    request: Request,
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.DEVELOPER,
        )
    ),
    db: Session = Depends(get_db),
) -> DatabaseConnectionResponse:
    """Register a database connection using a secrets-manager reference only."""
    asset = Asset(
        organization_id=membership.organization_id,
        name=payload.name.strip(),
        asset_type=AssetType.DATABASE,
        environment=AssetEnvironment.PRODUCTION,
        criticality=AssetCriticality.CRITICAL,
        status=AssetStatus.PENDING_CONNECTION,
        identifier=f"{payload.engine.value}://{payload.host.strip()}:{payload.port}/{payload.database_name.strip()}",
        description=f"Read-only {payload.engine.value} monitoring target ({payload.monitoring_mode}).",
        created_by_user_id=membership.user_id,
    )
    db.add(asset)
    db.flush()

    conn = DatabaseConnection(
        organization_id=membership.organization_id,
        asset_id=asset.id,
        name=payload.name.strip(),
        engine=payload.engine,
        host=payload.host.strip(),
        port=payload.port,
        database_name=payload.database_name.strip(),
        readonly_username=payload.readonly_username.strip(),
        ssl_mode=payload.ssl_mode.strip(),
        credential_ref=payload.credential_ref,
        monitoring_mode=payload.monitoring_mode,
        status=DatabaseConnectionStatus.AWAITING_CREDENTIALS,
    )
    db.add(conn)
    db.flush()

    record_audit_event(
        db,
        action="database.connection.registered",
        resource_type="database_connection",
        resource_id=str(conn.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={
            "engine": conn.engine.value,
            "host": conn.host,
            "database": conn.database_name,
            "monitoring_mode": conn.monitoring_mode,
        },
    )
    db.commit()
    db.refresh(conn)
    return _to_db_conn_response(conn, db)


@router.post(
    "/organizations/{org_id}/databases/{db_id}/probe",
    response_model=DatabaseConnectionResponse,
)
def probe_database(
    db_id: uuid.UUID,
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
) -> DatabaseConnectionResponse:
    """Perform a safe read-only connectivity probe against the registered database."""
    conn = db.scalar(
        select(DatabaseConnection).where(
            DatabaseConnection.organization_id == membership.organization_id,
            DatabaseConnection.uuid == db_id,
        )
    )
    if conn is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Database connection not found",
        )

    summary = probe_database_connection(conn)
    if conn.status == DatabaseConnectionStatus.ACTIVE and conn.asset_id is not None:
        asset = db.get(Asset, conn.asset_id)
        if asset is not None:
            asset.status = AssetStatus.ACTIVE

    record_audit_event(
        db,
        action="database.connection.probed",
        resource_type="database_connection",
        resource_id=str(conn.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"result_status": summary.get("status")},
    )
    db.commit()
    db.refresh(conn)
    return _to_db_conn_response(conn, db)


@router.delete(
    "/organizations/{org_id}/databases/{db_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_database_connection(
    db_id: uuid.UUID,
    request: Request,
    membership: Membership = Depends(require_org_roles(MembershipRole.OWNER, MembershipRole.ADMIN)),
    db: Session = Depends(get_db),
) -> Response:
    """Remove a registered database connection."""
    conn = db.scalar(
        select(DatabaseConnection).where(
            DatabaseConnection.organization_id == membership.organization_id,
            DatabaseConnection.uuid == db_id,
        )
    )
    if conn is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Database connection not found",
        )
    record_audit_event(
        db,
        action="database.connection.deleted",
        resource_type="database_connection",
        resource_id=str(conn.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"name": conn.name},
    )
    db.delete(conn)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/organizations/{org_id}/databases/{db_id}/events/ingest",
    response_model=dict[str, Any],
    status_code=status.HTTP_201_CREATED,
)
def ingest_database_audit_events(
    db_id: uuid.UUID,
    payload: DatabaseAuditIngestRequest,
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
) -> dict[str, Any]:
    """Ingest PostgreSQL audit events and run deterministic threat rules."""
    conn = db.scalar(
        select(DatabaseConnection).where(
            DatabaseConnection.organization_id == membership.organization_id,
            DatabaseConnection.uuid == db_id,
        )
    )
    if conn is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Database connection not found",
        )

    emitted: list[SecurityEvent] = []
    for item in payload.events:
        detected = evaluate_database_telemetry_event(
            organization_id=membership.organization_id,
            conn=conn,
            query_text=item.query_text,
            event_kind=item.event_kind,
            db_user=item.db_user,
            client_ip=item.client_ip,
            rows_returned=item.rows_returned,
            failed_attempts=item.failed_attempts,
            sqlstate=item.sqlstate,
            occurred_at=item.occurred_at,
        )
        for ev in detected:
            db.add(ev)
            emitted.append(ev)

    db.flush()
    record_audit_event(
        db,
        action="database.telemetry.ingested",
        resource_type="database_connection",
        resource_id=str(conn.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={
            "events_received": len(payload.events),
            "detections_created": len(emitted),
        },
    )
    db.commit()
    return {
        "events_received": len(payload.events),
        "detections_created": len(emitted),
        "detected_ids": [str(ev.uuid) for ev in emitted],
    }


@router.get("/organizations/{org_id}/databases/events", response_model=list[SecurityEventResponse])
def list_database_security_events(
    severity: EventSeverity | None = None,
    investigation_status: InvestigationStatus | None = None,
    search: str | None = Query(default=None, max_length=120),
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> list[SecurityEventResponse]:
    """List database security alerts and audit anomalies for this tenant."""
    stmt = select(SecurityEvent).where(
        SecurityEvent.organization_id == membership.organization_id,
        SecurityEvent.source_domain == SecurityEventDomain.DATABASE,
    )
    if severity is not None:
        stmt = stmt.where(SecurityEvent.severity == severity)
    if investigation_status is not None:
        stmt = stmt.where(SecurityEvent.investigation_status == investigation_status)
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                SecurityEvent.title.ilike(pattern),
                SecurityEvent.event_type.ilike(pattern),
                SecurityEvent.actor.ilike(pattern),
            )
        )
    rows = db.scalars(stmt.order_by(SecurityEvent.occurred_at.desc()).limit(100)).all()
    return [_to_sec_event_response(row, db) for row in rows]


@router.patch(
    "/organizations/{org_id}/security-events/{event_id}",
    response_model=SecurityEventResponse,
)
def update_security_event_status(
    event_id: uuid.UUID,
    payload: SecurityEventStatusUpdate,
    request: Request,
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.SECURITY_ANALYST,
        )
    ),
    db: Session = Depends(get_db),
) -> SecurityEventResponse:
    """Update triage status of a SecurityEvent."""
    ev = db.scalar(
        select(SecurityEvent).where(
            SecurityEvent.organization_id == membership.organization_id,
            SecurityEvent.uuid == event_id,
        )
    )
    if ev is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security event not found",
        )
    previous = ev.investigation_status.value
    ev.investigation_status = payload.investigation_status
    record_audit_event(
        db,
        action="security_event.status_updated",
        resource_type="security_event",
        resource_id=str(ev.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={
            "previous_status": previous,
            "new_status": payload.investigation_status.value,
        },
    )
    db.commit()
    db.refresh(ev)
    return _to_sec_event_response(ev, db)
