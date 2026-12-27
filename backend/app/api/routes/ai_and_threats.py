"""AI Security Guardrails and Threat Center Incident Management routes."""

import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_org_membership, require_org_roles
from app.database.session import get_db
from app.models.asset import Asset
from app.models.incident import Incident, IncidentSeverity, IncidentStatus
from app.models.membership import Membership, MembershipRole
from app.models.security_telemetry import SecurityEvent, SecurityEventDomain
from app.schemas.ai_and_threats import (
    AIInspectRequest,
    AIInspectResponse,
    IncidentResponse,
    IncidentUpdateRequest,
)
from app.schemas.database_security import SecurityEventResponse
from app.services.ai_provider import get_ai_provider_status
from app.services.ai_security import inspect_ai_interaction
from app.services.audit import record_audit_event
from app.services.threat_intel import correlate_organization_threats, investigate_incident

router = APIRouter(tags=["ai-and-threats"])


def _to_incident_response(item: Incident) -> IncidentResponse:
    return IncidentResponse(
        id=item.uuid,
        title=item.title,
        category=item.category,
        severity=item.severity,
        status=item.status,
        detection_source=item.detection_source,
        summary=item.summary,
        affected_assets_json=item.affected_assets_json,
        evidence_refs_json=item.evidence_refs_json,
        ai_investigation_json=item.ai_investigation_json,
        assigned_analyst_email=item.assigned_analyst_email,
        remediation_steps=item.remediation_steps,
        investigation_notes=item.investigation_notes,
        first_detected_at=item.first_detected_at,
        last_observed_at=item.last_observed_at,
        resolved_at=item.resolved_at,
    )


@router.get("/organizations/{org_id}/ai-security/status")
def ai_security_status(
    _membership: Membership = Depends(get_org_membership),
) -> dict[str, Any]:
    """Return honest LLM provider configuration and deterministic guardrail state."""
    return {
        "guardrails_active": True,
        "provider": get_ai_provider_status(),
    }


@router.post("/organizations/{org_id}/ai-security/inspect", response_model=AIInspectResponse)
def inspect_ai_payload(
    payload: AIInspectRequest,
    request: Request,
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> AIInspectResponse:
    """Inspect prompts, RAG chunks, tool calls, and model outputs using deterministic policies."""
    result, events = inspect_ai_interaction(
        organization_id=membership.organization_id,
        organization_uuid=str(membership.organization.uuid),
        actor_email=membership.user.email,
        actor_role=membership.role,
        application_name=payload.application_name,
        prompt_text=payload.prompt_text,
        model_output=payload.model_output,
        retrieved_chunks=[c.model_dump() for c in payload.retrieved_chunks],
        requested_tool=payload.requested_tool,
        mcp_server=payload.mcp_server,
    )
    for ev in events:
        db.add(ev)

    if not result["allowed"] or result["detections"]:
        record_audit_event(
            db,
            action="ai.guardrail.triggered",
            resource_type="ai_application",
            resource_id=payload.application_name,
            organization_id=membership.organization_id,
            actor_user=membership.user,
            request=request,
            details={
                "allowed": result["allowed"],
                "tool_decision": result["tool_decision"],
                "detections_count": len(result["detections"]),
            },
        )
    db.commit()
    return AIInspectResponse(**result)


@router.get("/organizations/{org_id}/ai-security/events", response_model=list[SecurityEventResponse])
def list_ai_security_events(
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> list[SecurityEventResponse]:
    """List AI guardrail detections (prompt injection, RAG blocks, secret redactions, tool denials)."""
    rows = db.scalars(
        select(SecurityEvent)
        .where(
            SecurityEvent.organization_id == membership.organization_id,
            SecurityEvent.source_domain == SecurityEventDomain.AI,
        )
        .order_by(SecurityEvent.occurred_at.desc())
        .limit(100)
    ).all()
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


@router.get("/organizations/{org_id}/incidents", response_model=list[IncidentResponse])
def list_incidents(
    incident_status: IncidentStatus | None = None,
    severity: IncidentSeverity | None = None,
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> list[IncidentResponse]:
    """List Threat Center incidents for the active organization."""
    stmt = select(Incident).where(Incident.organization_id == membership.organization_id)
    if incident_status is not None:
        stmt = stmt.where(Incident.status == incident_status)
    if severity is not None:
        stmt = stmt.where(Incident.severity == severity)
    rows = db.scalars(stmt.order_by(Incident.last_observed_at.desc())).all()
    return [_to_incident_response(row) for row in rows]


@router.post("/organizations/{org_id}/incidents/correlate", response_model=list[IncidentResponse])
def run_threat_correlation(
    request: Request,
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.SECURITY_ANALYST,
            MembershipRole.DEVELOPER,
        )
    ),
    db: Session = Depends(get_db),
) -> list[IncidentResponse]:
    """Correlate open vulnerabilities and runtime telemetry into Threat Center incidents."""
    incidents = correlate_organization_threats(db, membership.organization_id)
    record_audit_event(
        db,
        action="threat_center.correlation_run",
        resource_type="incident",
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"correlated_incidents": len(incidents)},
    )
    db.commit()
    return [_to_incident_response(item) for item in incidents]


@router.post(
    "/organizations/{org_id}/incidents/{incident_id}/investigate",
    response_model=IncidentResponse,
)
def run_incident_investigation(
    incident_id: uuid.UUID,
    request: Request,
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.SECURITY_ANALYST,
            MembershipRole.DEVELOPER,
        )
    ),
    db: Session = Depends(get_db),
) -> IncidentResponse:
    """Generate a structured investigation separating evidence from AI hypotheses."""
    incident = db.scalar(
        select(Incident).where(
            Incident.organization_id == membership.organization_id,
            Incident.uuid == incident_id,
        )
    )
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    structured = investigate_incident(incident)
    record_audit_event(
        db,
        action="incident.investigated",
        resource_type="incident",
        resource_id=str(incident.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"provider_used": structured.get("provider_used")},
    )
    db.commit()
    db.refresh(incident)
    return _to_incident_response(incident)


@router.patch(
    "/organizations/{org_id}/incidents/{incident_id}",
    response_model=IncidentResponse,
)
def update_incident(
    incident_id: uuid.UUID,
    payload: IncidentUpdateRequest,
    request: Request,
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.SECURITY_ANALYST,
        )
    ),
    db: Session = Depends(get_db),
) -> IncidentResponse:
    """Update incident status, analyst assignment, or investigation notes."""
    incident = db.scalar(
        select(Incident).where(
            Incident.organization_id == membership.organization_id,
            Incident.uuid == incident_id,
        )
    )
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    if payload.status is not None:
        incident.status = payload.status
        incident.resolved_at = (
            datetime.now(timezone.utc) if payload.status == IncidentStatus.RESOLVED else None
        )
    if payload.assigned_analyst_email is not None:
        incident.assigned_analyst_email = payload.assigned_analyst_email.strip() or None
    if payload.investigation_notes is not None:
        incident.investigation_notes = payload.investigation_notes

    record_audit_event(
        db,
        action="incident.updated",
        resource_type="incident",
        resource_id=str(incident.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details=payload.model_dump(exclude_none=True),
    )
    db.commit()
    db.refresh(incident)
    return _to_incident_response(incident)
