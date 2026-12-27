"""FastAPI dependency functions for authentication, tenant scoping, and RBAC."""

import uuid
from collections.abc import Callable

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import decode_token
from app.database.session import get_db, set_tenant_context
from app.models.audit_log import AuditStatus
from app.models.membership import Membership, MembershipRole
from app.models.organization import Organization
from app.models.user import User
from app.services.audit import record_audit_event

oauth2_scheme = OAuth2PasswordBearer(tokenUrl=f"{settings.API_V1_PREFIX}/auth/login")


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

    user = db.scalar(select(User).where(User.uuid == user_uuid))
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


def get_org_membership(
    org_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
) -> Membership:
    """Validate organization existence, verify user membership, and bind tenant RLS context."""
    organization = db.scalar(select(Organization).where(Organization.uuid == org_id))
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
    if membership is None:
        record_audit_event(
            db,
            action="tenant.access.denied",
            resource_type="organization",
            resource_id=str(organization.uuid),
            status=AuditStatus.DENIED,
            organization_id=organization.id,
            actor_user=current_user,
            request=request,
            details={"reason": "user_not_a_member"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not a member of this organization",
        )

    set_tenant_context(db, organization.uuid)
    return membership


def require_org_roles(*allowed_roles: MembershipRole) -> Callable[..., Membership]:
    """Build a dependency enforcing one of the permitted organization RBAC roles."""

    def _check_role(
        request: Request,
        membership: Membership = Depends(get_org_membership),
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
                    "required_roles": [role.value for role in allowed_roles],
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
            detail="Enable email two-factor authentication before changing security policies",
        )
    try:
        payload = decode_token(token, expected_type="access")
    except (jwt.InvalidTokenError, TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
        ) from exc
    if payload.get("mfa_verified") is not True:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="A fresh two-factor-authenticated session is required",
        )
    return current_user
