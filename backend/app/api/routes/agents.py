"""Hybrid Customer Security Agent enrollment, config signing, heartbeat, and ingestion routes."""

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_org_membership, require_org_roles
from app.core.security import hash_token
from app.database.session import get_db
from app.models.agent import Agent, AgentEnrollment, AgentStatus
from app.models.membership import Membership, MembershipRole
from app.models.vulnerability import (
    Vulnerability,
    VulnerabilityCategory,
    VulnerabilitySeverity,
    VulnerabilityStatus,
)
from app.scanners.runner import redact_secret_value
from app.schemas.agent import (
    AgentConfigUpdateRequest,
    AgentEnrollmentCreate,
    AgentEnrollmentCreatedResponse,
    AgentEnrollRequest,
    AgentEnrollResponse,
    AgentFindingsIngestRequest,
    AgentResponse,
)
from app.services.agent_signing import get_config_public_key_b64, sign_agent_config
from app.services.audit import record_audit_event

router = APIRouter(tags=["agents"])

_DEFAULT_AGENT_CONFIG: dict[str, Any] = {
    "scan_interval_seconds": 300,
    "enable_gitleaks": True,
    "enable_semgrep": True,
    "enable_trivy": True,
    "upload_source_code": False,
    "allow_remote_shell": False,
}


def _ensure_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _authenticate_agent(agent_key: str, db: Session) -> Agent:
    digest = hash_token(agent_key.strip())
    agent = db.scalar(select(Agent).where(Agent.api_key_hash == digest))
    if agent is None or agent.status == AgentStatus.REVOKED:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked agent identity key",
        )
    return agent


def _to_agent_response(agent: Agent) -> AgentResponse:
    return AgentResponse(
        id=agent.uuid,
        name=agent.name,
        hostname=agent.hostname,
        os_platform=agent.os_platform,
        agent_version=agent.agent_version,
        api_key_prefix=agent.api_key_prefix,
        status=agent.status,
        approved_config_json=agent.approved_config_json,
        config_signature=agent.config_signature,
        last_heartbeat_at=agent.last_heartbeat_at,
        created_at=agent.created_at,
    )


@router.post(
    "/organizations/{org_id}/agents/enrollments",
    response_model=AgentEnrollmentCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_agent_enrollment_token(
    payload: AgentEnrollmentCreate,
    request: Request,
    membership: Membership = Depends(require_org_roles(MembershipRole.OWNER, MembershipRole.ADMIN)),
    db: Session = Depends(get_db),
) -> AgentEnrollmentCreatedResponse:
    """Issue a single-use revocable enrollment token for onboarding a customer agent."""
    raw_token = f"rk_enr_{secrets.token_urlsafe(32)}"
    expires_at = datetime.now(timezone.utc) + timedelta(hours=payload.expires_in_hours)
    enrollment = AgentEnrollment(
        organization_id=membership.organization_id,
        label=payload.label.strip(),
        enrollment_token_hash=hash_token(raw_token),
        token_prefix=raw_token[:14],
        expires_at=expires_at,
        created_by_user_id=membership.user_id,
    )
    db.add(enrollment)
    db.flush()
    record_audit_event(
        db,
        action="agent.enrollment_created",
        resource_type="agent_enrollment",
        resource_id=str(enrollment.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"label": enrollment.label},
    )
    db.commit()
    return AgentEnrollmentCreatedResponse(
        id=enrollment.uuid,
        label=enrollment.label,
        token_prefix=enrollment.token_prefix,
        enrollment_token=raw_token,
        expires_at=enrollment.expires_at,
    )


@router.get("/organizations/{org_id}/agents", response_model=list[AgentResponse])
def list_agents(
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> list[AgentResponse]:
    """List enrolled customer security agents for this organization."""
    rows = db.scalars(
        select(Agent)
        .where(Agent.organization_id == membership.organization_id)
        .order_by(Agent.created_at.desc())
    ).all()
    return [_to_agent_response(row) for row in rows]


@router.post("/organizations/{org_id}/agents/{agent_id}/config", response_model=AgentResponse)
def update_agent_config(
    agent_id: uuid.UUID,
    payload: AgentConfigUpdateRequest,
    request: Request,
    membership: Membership = Depends(require_org_roles(MembershipRole.OWNER, MembershipRole.ADMIN)),
    db: Session = Depends(get_db),
) -> AgentResponse:
    """Update and Ed25519-sign an agent's approved configuration."""
    agent = db.scalar(
        select(Agent).where(
            Agent.organization_id == membership.organization_id,
            Agent.uuid == agent_id,
        )
    )
    if agent is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")

    # Security invariant: never allow cloud-forced full source uploads or remote shell execution.
    new_config = {
        "scan_interval_seconds": payload.scan_interval_seconds,
        "enable_gitleaks": payload.enable_gitleaks,
        "enable_semgrep": payload.enable_semgrep,
        "enable_trivy": payload.enable_trivy,
        "upload_source_code": False,
        "allow_remote_shell": False,
    }
    agent.approved_config_json = new_config
    agent.config_signature = sign_agent_config(new_config)
    record_audit_event(
        db,
        action="agent.config_signed",
        resource_type="agent",
        resource_id=str(agent.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details=new_config,
    )
    db.commit()
    db.refresh(agent)
    return _to_agent_response(agent)


@router.post("/organizations/{org_id}/agents/{agent_id}/revoke", response_model=AgentResponse)
def revoke_agent(
    agent_id: uuid.UUID,
    request: Request,
    membership: Membership = Depends(require_org_roles(MembershipRole.OWNER, MembershipRole.ADMIN)),
    db: Session = Depends(get_db),
) -> AgentResponse:
    """Immediately revoke an agent's identity key."""
    agent = db.scalar(
        select(Agent).where(
            Agent.organization_id == membership.organization_id,
            Agent.uuid == agent_id,
        )
    )
    if agent is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")

    agent.status = AgentStatus.REVOKED
    record_audit_event(
        db,
        action="agent.revoked",
        resource_type="agent",
        resource_id=str(agent.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"name": agent.name, "hostname": agent.hostname},
    )
    db.commit()
    db.refresh(agent)
    return _to_agent_response(agent)


@router.post("/agents/enroll", response_model=AgentEnrollResponse, status_code=status.HTTP_201_CREATED)
def enroll_customer_agent(
    payload: AgentEnrollRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> AgentEnrollResponse:
    """Exchange a single-use enrollment token for a revocable agent identity and signed config."""
    token_digest = hash_token(payload.enrollment_token.strip())
    enrollment = db.scalar(
        select(AgentEnrollment)
        .where(AgentEnrollment.enrollment_token_hash == token_digest)
        .with_for_update()
    )
    now = datetime.now(timezone.utc)
    if (
        enrollment is None
        or enrollment.revoked_at is not None
        or enrollment.used_at is not None
        or _ensure_utc(enrollment.expires_at) <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or already used enrollment token",
        )

    enrollment.used_at = now
    raw_agent_key = f"rk_agt_{secrets.token_urlsafe(32)}"
    signature = sign_agent_config(_DEFAULT_AGENT_CONFIG)

    agent = Agent(
        organization_id=enrollment.organization_id,
        enrollment_id=enrollment.id,
        name=payload.name.strip(),
        hostname=payload.hostname.strip(),
        os_platform=payload.os_platform.strip(),
        agent_version=payload.agent_version.strip(),
        api_key_hash=hash_token(raw_agent_key),
        api_key_prefix=raw_agent_key[:14],
        status=AgentStatus.ACTIVE,
        approved_config_json=_DEFAULT_AGENT_CONFIG,
        config_signature=signature,
        last_heartbeat_at=now,
    )
    db.add(agent)
    db.flush()
    record_audit_event(
        db,
        action="agent.enrolled",
        resource_type="agent",
        resource_id=str(agent.uuid),
        organization_id=enrollment.organization_id,
        request=request,
        details={"name": agent.name, "hostname": agent.hostname},
    )
    db.commit()
    return AgentEnrollResponse(
        agent_id=agent.uuid,
        agent_key=raw_agent_key,
        config_public_key_b64=get_config_public_key_b64(),
        approved_config=agent.approved_config_json,
        config_signature=agent.config_signature,
    )


@router.post("/agents/heartbeat")
def agent_heartbeat(
    x_raktrix_agent_key: str = Header(..., alias="X-Raktrix-Agent-Key"),
    agent_version: str | None = None,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Record agent heartbeat and return the current Ed25519-signed configuration."""
    agent = _authenticate_agent(x_raktrix_agent_key, db)
    agent.last_heartbeat_at = datetime.now(timezone.utc)
    if agent_version:
        agent.agent_version = agent_version.strip()[:40]
    db.commit()
    return {
        "status": "ok",
        "agent_id": str(agent.uuid),
        "approved_config": agent.approved_config_json,
        "config_signature": agent.config_signature,
    }


@router.post("/agents/findings/ingest", status_code=status.HTTP_202_ACCEPTED)
def agent_ingest_findings(
    payload: AgentFindingsIngestRequest,
    request: Request,
    x_raktrix_agent_key: str = Header(..., alias="X-Raktrix-Agent-Key"),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Ingest sanitized security findings transmitted by an enrolled customer agent."""
    agent = _authenticate_agent(x_raktrix_agent_key, db)
    now = datetime.now(timezone.utc)
    agent.last_heartbeat_at = now

    created_count = 0
    for item in payload.findings:
        try:
            cat = VulnerabilityCategory(item.category)
        except ValueError:
            cat = VulnerabilityCategory.SAST
        try:
            sev = VulnerabilitySeverity(item.severity)
        except ValueError:
            sev = VulnerabilitySeverity.MEDIUM

        # Defense-in-depth: re-redact any secret snippet before storing.
        snippet = (
            redact_secret_value(item.code_snippet_redacted)
            if cat == VulnerabilityCategory.SECRET_EXPOSURE and item.code_snippet_redacted
            else item.code_snippet_redacted
        )
        fp_raw = "|".join(
            [
                item.scanner_source,
                item.rule_id or item.title,
                item.file_path or "",
                str(item.line_number or 0),
                payload.repository_full_name or "",
            ]
        )
        fp = hashlib.sha256(fp_raw.encode("utf-8")).hexdigest()

        existing = db.scalar(
            select(Vulnerability).where(
                Vulnerability.organization_id == agent.organization_id,
                Vulnerability.fingerprint == fp,
            )
        )
        if existing is None:
            db.add(
                Vulnerability(
                    organization_id=agent.organization_id,
                    fingerprint=fp,
                    title=item.title,
                    description=item.description,
                    category=cat,
                    severity=sev,
                    status=VulnerabilityStatus.OPEN,
                    scanner_source=item.scanner_source,
                    rule_id=item.rule_id,
                    file_path=item.file_path,
                    line_number=item.line_number,
                    code_snippet_redacted=snippet,
                    remediation_guidance=item.remediation_guidance,
                    first_detected_at=now,
                    last_detected_at=now,
                )
            )
            created_count += 1
        else:
            existing.last_detected_at = now

    record_audit_event(
        db,
        action="agent.findings_ingested",
        resource_type="agent",
        resource_id=str(agent.uuid),
        organization_id=agent.organization_id,
        request=request,
        details={"received": len(payload.findings), "new_vulnerabilities": created_count},
    )
    db.commit()
    return {
        "accepted": True,
        "received": len(payload.findings),
        "new_vulnerabilities": created_count,
    }
