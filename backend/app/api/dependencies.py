
"""FastAPI dependency functions for authentication, tenant scoping, and RBAC."""

import uuid
from collections.abc import Callable

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.client_ip import resolve_client_ip
from app.core.config import settings
from app.core.logging import get_logger, redact_sensitive_data
from app.core.security import decode_token
from app.database.session import get_db, set_tenant_context
from app.models.audit_log import AuditLog, AuditStatus
from app.models.membership import Membership, MembershipRole
from app.models.organization import Organization
from app.models.user import User
from app.services.audit import record_audit_event


logger = get_logger("authorization")

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl=f"{settings.API_V1_PREFIX}/auth/login"
)


def _record_denied_tenant_access(
    db: Session,
    organization: Organization,
    current_user: User,
    request: Request,
) -> None:
    """
    Persist a denied-access audit record without creating a notification
    for a user who is not a member of the target organization.

    Tenant context is established only for this audit INSERT.
    The transaction-local setting resets after commit.
    """
    try:
        set_tenant_context(db, organization.uuid)

        user_agent = request.headers.get("user-agent")

        entry = AuditLog(
            uuid=uuid.uuid4(),
            organization_id=organization.id,
            actor_user_id=current_user.id,
            actor_email=current_user.email,
            action="tenant.access.denied",
            resource_type="organization",
            resource_id=str(organization.uuid),
            status=AuditStatus.DENIED,
            severity="high",
            ip_address=resolve_client_ip(request),
            user_agent=user_agent[:512] if user_agent else None,
            details_json=redact_sensitive_data(
                {"reason": "user_not_a_member"}
            ),
        )

        db.add(entry)
        db.commit()

    except Exception:
        db.rollback()
        logger.exception(
            "Failed to persist denied tenant access audit event",
            extra={
                "extra_fields": {
                    "user_id": current_user.id,
                    "organization_uuid": str(organization.uuid),
                }
            },
        )


def get_current_user(
    db: Session = Depends(get_db),
    token: str = Depends(oauth2_scheme),
) -> User:
    """Resolve and authenticate the user encoded in the bearer access JWT."""

    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = decode_token(token, expected_type="access")
        subject = payload.get("sub")

        if subject is None:
            raise credentials_exception

        user_uuid = uuid.UUID(str(subject))

    except (jwt.InvalidTokenError, TypeError, ValueError) as exc:
        raise credentials_exception from exc

    user = db.scalar(
        select(User).where(User.uuid == user_uuid)
    )

    if user is None:
        raise credentials_exception

    return user


def get_current_active_user(
    current_user: User = Depends(get_current_user),
) -> User:
    """Ensure the authenticated user account is active."""

    if not current_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user account",
        )

    return current_user


def _resolve_org_membership(
    org_id: uuid.UUID,
    request: Request,
    current_user: User,
    db: Session,
    *,
    allow_inactive: bool,
) -> Membership:
    """Verify organization membership before establishing tenant context."""

    organization = db.scalar(
        select(Organization).where(
            Organization.uuid == org_id
        )
    )

    if organization is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found",
        )

    membership = db.scalar(
        select(Membership).where(
            Membership.organization_id == organization.id,
            Membership.user_id == current_user.id,
        )
    )

    # Non-members receive no tenant-scoped API access.
    if membership is None:
        _record_denied_tenant_access(
            db,
            organization,
            current_user,
            request,
        )

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not a member of this organization",
        )

    # Membership has been verified. Bind the tenant context.
    set_tenant_context(db, organization.uuid)

    if not organization.is_active and not allow_inactive:
        record_audit_event(
            db,
            action="tenant.access.denied",
            resource_type="organization",
            resource_id=str(organization.uuid),
            status=AuditStatus.DENIED,
            organization_id=organization.id,
            actor_user=current_user,
            request=request,
            details={"reason": "organization_inactive"},
        )

        db.commit()

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organization is inactive",
        )

    return membership


def get_org_membership(
    org_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
) -> Membership:
    """Validate active organization membership and bind tenant context."""

    return _resolve_org_membership(
        org_id,
        request,
        current_user,
        db,
        allow_inactive=False,
    )


def get_org_lifecycle_membership(
    org_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
) -> Membership:
    """Resolve membership for authorized inactive-organization lifecycle operations."""

    return _resolve_org_membership(
        org_id,
        request,
        current_user,
        db,
        allow_inactive=True,
    )


def require_org_roles(
    *allowed_roles: MembershipRole,
    allow_inactive: bool = False,
) -> Callable[..., Membership]:
    """Build a dependency enforcing permitted organization RBAC roles."""

    membership_dependency = (
        get_org_lifecycle_membership
        if allow_inactive
        else get_org_membership
    )

    def _check_role(
        request: Request,
        membership: Membership = Depends(membership_dependency),
        db: Session = Depends(get_db),
    ) -> Membership:

        if membership.role not in allowed_roles:
            record_audit_event(
                db,
                action="rbac.permission.denied",
                resource_type="organization",
                resource_id=str(membership.organization.uuid),
                status=AuditStatus.DENIED,
                organization_id=membership.organization_id,
                actor_user=membership.user,
                request=request,
                details={
                    "role": membership.role.value,
                    "required_roles": [
                        role.value for role in allowed_roles
                    ],
                },
            )

            db.commit()

            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient organization permissions",
            )

        return membership

    return _check_role


def require_policy_mfa(
    current_user: User = Depends(get_current_active_user),
    token: str = Depends(oauth2_scheme),
) -> User:
    """Require an enabled 2FA account and an MFA-verified access token."""

    if not current_user.two_factor_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Enable email two-factor authentication "
                "before changing security policies"
            ),
        )

    try:
        payload = decode_token(
            token,
            expected_type="access",
        )

    except (jwt.InvalidTokenError, TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
        ) from exc

    if payload.get("mfa_verified") is not True:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "A fresh two-factor-authenticated session "
                "is required"
            ),
        )

    return current_user
