"""Security policies, notifications, and posture reporting routes."""

import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.dependencies import (
    get_org_membership,
    require_org_roles,
    require_policy_mfa,
)
from app.database.session import get_db
from app.models.audit_log import AuditStatus
from app.models.governance import Notification, SecurityPolicy
from app.models.membership import Membership, MembershipRole
from app.schemas.governance import (
    NotificationListResponse,
    NotificationResponse,
    SecurityPolicyCreate,
    SecurityPolicyResponse,
    SecurityPolicyUpdate,
)
from app.services.audit import record_audit_event
from app.services.policy_engine import evaluate_policies, seed_default_policies
from app.services.policy_integrity import policy_integrity_hash, policy_integrity_matches
from app.services.reporting import generate_organization_report, render_report_markdown

router = APIRouter(prefix="/organizations/{org_id}", tags=["governance"])


def _to_policy_response(p: SecurityPolicy) -> SecurityPolicyResponse:
    return SecurityPolicyResponse(
        id=p.uuid,
        name=p.name,
        policy_type=p.policy_type,
        enabled=p.enabled,
        enforcement_mode=p.enforcement_mode,
        config_json=p.config_json,
        integrity_verified=policy_integrity_matches(p),
        created_at=p.created_at,
    )


def _to_notification_response(n: Notification) -> NotificationResponse:
    return NotificationResponse(
        id=n.uuid,
        severity=n.severity,
        title=n.title,
        message=n.message,
        source_type=n.source_type,
        source_id=n.source_id,
        is_read=n.is_read,
        read_at=n.read_at,
        created_at=n.created_at,
    )


@router.get("/policies", response_model=list[SecurityPolicyResponse])
def list_policies(
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> list[SecurityPolicyResponse]:
    """List deterministic security policies for this organization."""
    rows = db.scalars(
        select(SecurityPolicy)
        .where(SecurityPolicy.organization_id == membership.organization_id)
        .order_by(SecurityPolicy.created_at.asc())
    ).all()
    return [_to_policy_response(row) for row in rows]


@router.post("/policies/defaults", response_model=list[SecurityPolicyResponse], status_code=status.HTTP_201_CREATED)
def initialize_default_policies(
    request: Request,
    _mfa_user=Depends(require_policy_mfa),
    membership: Membership = Depends(require_org_roles(MembershipRole.OWNER, MembershipRole.ADMIN)),
    db: Session = Depends(get_db),
) -> list[SecurityPolicyResponse]:
    """Seed recommended deterministic baseline security policies."""
    created = seed_default_policies(db, membership.organization_id)
    record_audit_event(
        db,
        action="policy.defaults_seeded",
        resource_type="security_policy",
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"count": len(created)},
    )
    db.commit()
    return [_to_policy_response(row) for row in created]


@router.post("/policies", response_model=SecurityPolicyResponse, status_code=status.HTTP_201_CREATED)
def create_policy(
    payload: SecurityPolicyCreate,
    request: Request,
    _mfa_user=Depends(require_policy_mfa),
    membership: Membership = Depends(require_org_roles(MembershipRole.OWNER, MembershipRole.ADMIN)),
    db: Session = Depends(get_db),
) -> SecurityPolicyResponse:
    """Create a deterministic security policy."""
    policy = SecurityPolicy(
        organization_id=membership.organization_id,
        name=payload.name.strip(),
        policy_type=payload.policy_type,
        enabled=payload.enabled,
        enforcement_mode=payload.enforcement_mode,
        config_json=payload.config_json,
    )
    db.add(policy)
    db.flush()
    policy.integrity_hash = policy_integrity_hash(
        name=policy.name,
        policy_type=policy.policy_type.value,
        enabled=policy.enabled,
        enforcement_mode=policy.enforcement_mode.value,
        config_json=policy.config_json,
    )
    record_audit_event(
        db,
        action="policy.created",
        resource_type="security_policy",
        resource_id=str(policy.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"policy_type": policy.policy_type.value},
    )
    db.commit()
    db.refresh(policy)
    return _to_policy_response(policy)


@router.patch("/policies/{policy_id}", response_model=SecurityPolicyResponse)
def update_policy(
    policy_id: uuid.UUID,
    payload: SecurityPolicyUpdate,
    request: Request,
    _mfa_user=Depends(require_policy_mfa),
    membership: Membership = Depends(require_org_roles(MembershipRole.OWNER, MembershipRole.ADMIN)),
    db: Session = Depends(get_db),
) -> SecurityPolicyResponse:
    """Update a security policy."""
    policy = db.scalar(
        select(SecurityPolicy).where(
            SecurityPolicy.organization_id == membership.organization_id,
            SecurityPolicy.uuid == policy_id,
        )
    )
    if policy is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")

    if policy.integrity_hash is not None and not policy_integrity_matches(policy):
        record_audit_event(
            db,
            action="policy.integrity_violation",
            resource_type="security_policy",
            resource_id=str(policy.uuid),
            organization_id=membership.organization_id,
            actor_user=membership.user,
            status=AuditStatus.DENIED,
            request=request,
            severity="critical",
            details={"reason": "policy_integrity_mismatch"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Policy integrity verification failed. Refusing to modify a tampered policy; "
                "delete and recreate the rule instead."
            ),
        )

    for field, val in payload.model_dump(exclude_none=True).items():
        setattr(policy, field, val)
    policy.integrity_hash = policy_integrity_hash(
        name=policy.name,
        policy_type=policy.policy_type.value,
        enabled=policy.enabled,
        enforcement_mode=policy.enforcement_mode.value,
        config_json=policy.config_json,
    )
    record_audit_event(
        db,
        action="policy.updated",
        resource_type="security_policy",
        resource_id=str(policy.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details=payload.model_dump(exclude_none=True),
    )
    db.commit()
    db.refresh(policy)
    return _to_policy_response(policy)


@router.post("/policies/evaluate")
def run_policy_evaluation(
    request: Request,
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.SECURITY_ANALYST,
        )
    ),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Evaluate deterministic policies against current vulnerabilities and events."""
    results = evaluate_policies(db, membership.organization_id)
    record_audit_event(
        db,
        action="policy.evaluated",
        resource_type="security_policy",
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"evaluated": len(results)},
    )
    db.commit()
    return {"evaluated_count": len(results), "results": results}


@router.delete("/policies/{policy_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_policy(
    policy_id: uuid.UUID,
    request: Request,
    _mfa_user=Depends(require_policy_mfa),
    membership: Membership = Depends(require_org_roles(MembershipRole.OWNER, MembershipRole.ADMIN)),
    db: Session = Depends(get_db),
) -> Response:
    """Delete a security policy."""
    policy = db.scalar(
        select(SecurityPolicy).where(
            SecurityPolicy.organization_id == membership.organization_id,
            SecurityPolicy.uuid == policy_id,
        )
    )
    if policy is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")
    record_audit_event(
        db,
        action="policy.deleted",
        resource_type="security_policy",
        resource_id=str(policy.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
    )
    db.delete(policy)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/notifications", response_model=NotificationListResponse)
def list_notifications(
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> NotificationListResponse:
    """List tenant notifications and unread count."""
    rows = db.scalars(
        select(Notification)
        .where(Notification.organization_id == membership.organization_id)
        .order_by(Notification.created_at.desc())
        .limit(50)
    ).all()
    unread = db.scalar(
        select(func.count(Notification.id)).where(
            Notification.organization_id == membership.organization_id,
            Notification.is_read.is_(False),
        )
    ) or 0
    return NotificationListResponse(
        unread_count=unread,
        items=[_to_notification_response(r) for r in rows],
    )


@router.post("/notifications/{notification_id}/read", response_model=NotificationResponse)
def mark_notification_read(
    notification_id: uuid.UUID,
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> NotificationResponse:
    """Mark a notification as read."""
    item = db.scalar(
        select(Notification).where(
            Notification.organization_id == membership.organization_id,
            Notification.uuid == notification_id,
        )
    )
    if item is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found")
    item.is_read = True
    item.read_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(item)
    return _to_notification_response(item)


@router.get("/reports/summary")
def export_security_report(
    report_format: str = Query(default="json", alias="format", pattern=r"^(json|markdown)$"),
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> Any:
    """Generate a live executive security posture report in JSON or Markdown."""
    report = generate_organization_report(db, membership.organization)
    db.commit()
    if report_format == "markdown":
        return Response(
            content=render_report_markdown(report),
            media_type="text/markdown; charset=utf-8",
        )
    return report
