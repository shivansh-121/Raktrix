"""Audit trail recording helpers with automatic secret redaction."""

from typing import Any
from uuid import uuid4

from fastapi import Request
from sqlalchemy.orm import Session

from app.core.logging import redact_sensitive_data
from app.core.client_ip import resolve_client_ip
from app.models.audit_log import AuditLog, AuditStatus
from app.models.governance import Notification
from app.models.user import User


def extract_client_info(request: Request | None) -> tuple[str | None, str | None]:
    """Extract client IP address and truncated User-Agent from a request."""
    if request is None:
        return None, None
    ip_address = resolve_client_ip(request)
    user_agent = request.headers.get("user-agent")
    return ip_address, user_agent[:512] if user_agent else None


def record_audit_event(
    db: Session,
    *,
    action: str,
    resource_type: str,
    status: AuditStatus = AuditStatus.SUCCESS,
    organization_id: int | None = None,
    actor_user: User | None = None,
    actor_email: str | None = None,
    resource_id: str | None = None,
    request: Request | None = None,
    details: dict[str, Any] | None = None,
    severity: str | None = None,
) -> AuditLog:
    """Append a sanitized audit event to the active SQLAlchemy session."""
    ip_address, user_agent = extract_client_info(request)
    sanitized_details = redact_sensitive_data(details) if details is not None else None
    audit_uuid = uuid4()
    entry = AuditLog(
        uuid=audit_uuid,
        organization_id=organization_id,
        actor_user_id=actor_user.id if actor_user is not None else None,
        actor_email=actor_email or (actor_user.email if actor_user is not None else None),
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        status=status,
        severity=severity or _severity_for(status, action),
        ip_address=ip_address,
        user_agent=user_agent,
        details_json=sanitized_details if isinstance(sanitized_details, dict) else None,
    )
    db.add(entry)
    if organization_id is not None:
        severity_value = severity or _severity_for(status, action)
        notification = Notification(
            uuid=uuid4(),
            organization_id=organization_id,
            recipient_user_id=actor_user.id if actor_user is not None else None,
            severity=severity_value,
            title=f"Audit Event: {action}",
            message=f"{action} completed with {status.value} status.",
            source_type="audit_event",
            source_id=str(audit_uuid),
        )
        db.add(notification)
        pending = db.info.setdefault("push_pending", [])
        pending.append(notification.uuid)
    return entry


def _severity_for(status: AuditStatus, action: str) -> str:
    if status == AuditStatus.DENIED:
        return "high"
    if status == AuditStatus.FAILURE:
        return "critical"
    if "auth.login" in action or "policy" in action or "incident" in action:
        return "medium"
    return "low"
