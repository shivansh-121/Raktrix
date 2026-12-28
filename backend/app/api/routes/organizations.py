"""Multi-tenant organization and RBAC membership management routes."""

import re
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.api.dependencies import (
    get_current_active_user,
    get_org_membership,
    require_org_roles,
)
from app.database.session import get_db
from app.models.membership import Membership, MembershipRole
from app.models.organization import Organization
from app.models.user import User
from app.schemas.organization import (
    MemberAddRequest,
    MemberResponse,
    MemberRoleUpdate,
    OrganizationCreate,
    OrganizationResponse,
    OrganizationUpdate,
)
from app.services.audit import record_audit_event

router = APIRouter(prefix="/organizations", tags=["organizations"])


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.strip().lower()).strip("-")
    if len(slug) < 2:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Organization name or slug must contain at least 2 alphanumeric characters",
        )
    return slug[:100]


def _to_org_response(org: Organization, role: MembershipRole) -> OrganizationResponse:
    return OrganizationResponse(
        id=org.uuid,
        name=org.name,
        slug=org.slug,
        description=org.description,
        plan_tier=org.plan_tier,
        is_active=org.is_active,
        created_at=org.created_at,
        role=role,
    )


def _to_member_response(membership: Membership) -> MemberResponse:
    return MemberResponse(
        id=membership.uuid,
        user_id=membership.user.uuid,
        email=membership.user.email,
        full_name=membership.user.full_name,
        role=membership.role,
        created_at=membership.created_at,
    )


def _count_owners(db: Session, org_id: int) -> int:
    return db.scalar(
        select(func.count(Membership.id)).where(
            Membership.organization_id == org_id,
            Membership.role == MembershipRole.OWNER,
        )
    ) or 0


@router.post("", response_model=OrganizationResponse, status_code=status.HTTP_201_CREATED)
def create_organization(
    payload: OrganizationCreate,
    request: Request,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
) -> OrganizationResponse:
    """Create a new tenant organization and assign the creator as Owner."""
    slug = payload.slug if payload.slug is not None else _slugify(payload.name)
    existing = db.scalar(select(Organization).where(Organization.slug == slug))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An organization with this slug already exists",
        )

    organization = Organization(
        name=payload.name.strip(),
        slug=slug,
        description=payload.description,
    )
    db.add(organization)
    db.flush()

    membership = Membership(
        user_id=current_user.id,
        organization_id=organization.id,
        role=MembershipRole.OWNER,
    )
    db.add(membership)
    record_audit_event(
        db,
        action="organization.created",
        resource_type="organization",
        resource_id=str(organization.uuid),
        organization_id=organization.id,
        actor_user=current_user,
        request=request,
        details={"name": organization.name, "slug": organization.slug},
    )
    db.commit()
    db.refresh(organization)
    return _to_org_response(organization, membership.role)


@router.get("", response_model=list[OrganizationResponse])
def list_my_organizations(
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
) -> list[OrganizationResponse]:
    """List all organizations where the authenticated user holds a membership."""
    memberships = db.scalars(
        select(Membership)
        .options(selectinload(Membership.organization))
        .where(Membership.user_id == current_user.id)
        .order_by(Membership.organization_id)
    ).all()
    return [_to_org_response(m.organization, m.role) for m in memberships]


@router.get("/{org_id}", response_model=OrganizationResponse)
def get_organization(
    membership: Membership = Depends(get_org_membership),
) -> OrganizationResponse:
    """Return details for a tenant organization."""
    return _to_org_response(membership.organization, membership.role)


@router.patch("/{org_id}", response_model=OrganizationResponse)
def update_organization(
    payload: OrganizationUpdate,
    request: Request,
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            allow_inactive=True,
        )
    ),
    db: Session = Depends(get_db),
) -> OrganizationResponse:
    """Update organization metadata; only owners may modify or reactivate an inactive org."""
    organization = membership.organization
    if not organization.is_active and membership.role != MembershipRole.OWNER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only an organization owner can modify an inactive organization",
        )
    if payload.name is not None:
        organization.name = payload.name.strip()
    if payload.description is not None:
        organization.description = payload.description
    if payload.is_active is not None:
        organization.is_active = payload.is_active

    record_audit_event(
        db,
        action="organization.updated",
        resource_type="organization",
        resource_id=str(organization.uuid),
        organization_id=organization.id,
        actor_user=membership.user,
        request=request,
        details=payload.model_dump(exclude_none=True),
    )
    db.commit()
    db.refresh(organization)
    return _to_org_response(organization, membership.role)


@router.delete("/{org_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_organization(
    membership: Membership = Depends(
        require_org_roles(MembershipRole.OWNER, allow_inactive=True)
    ),
    db: Session = Depends(get_db),
) -> Response:
    """Delete a tenant organization and all tenant-scoped data (Owner only)."""
    db.delete(membership.organization)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{org_id}/members", response_model=list[MemberResponse])
def list_organization_members(
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> list[MemberResponse]:
    """List all members belonging to the organization."""
    memberships = db.scalars(
        select(Membership)
        .options(selectinload(Membership.user))
        .where(Membership.organization_id == membership.organization_id)
        .order_by(Membership.id)
    ).all()
    return [_to_member_response(item) for item in memberships]


@router.post("/{org_id}/members", response_model=MemberResponse, status_code=status.HTTP_201_CREATED)
def add_organization_member(
    payload: MemberAddRequest,
    request: Request,
    actor_membership: Membership = Depends(
        require_org_roles(MembershipRole.OWNER, MembershipRole.ADMIN)
    ),
    db: Session = Depends(get_db),
) -> MemberResponse:
    """Add an existing user to the organization with a designated RBAC role."""
    if payload.role == MembershipRole.OWNER and actor_membership.role != MembershipRole.OWNER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only an owner can grant the owner role",
        )

    target_email = payload.email.strip().lower()
    target_user = db.scalar(select(User).where(User.email == target_email))
    if target_user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User with this email was not found",
        )

    existing = db.scalar(
        select(Membership).where(
            Membership.organization_id == actor_membership.organization_id,
            Membership.user_id == target_user.id,
        )
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User is already a member of this organization",
        )

    new_membership = Membership(
        user_id=target_user.id,
        organization_id=actor_membership.organization_id,
        role=payload.role,
    )
    db.add(new_membership)
    db.flush()
    record_audit_event(
        db,
        action="member.added",
        resource_type="membership",
        resource_id=str(new_membership.uuid),
        organization_id=actor_membership.organization_id,
        actor_user=actor_membership.user,
        request=request,
        details={"member_email": target_user.email, "role": payload.role.value},
    )
    db.commit()
    db.refresh(new_membership)
    new_membership.user = target_user
    return _to_member_response(new_membership)


@router.patch("/{org_id}/members/{member_user_id}", response_model=MemberResponse)
def update_organization_member_role(
    member_user_id: uuid.UUID,
    payload: MemberRoleUpdate,
    request: Request,
    actor_membership: Membership = Depends(require_org_roles(MembershipRole.OWNER)),
    db: Session = Depends(get_db),
) -> MemberResponse:
    """Update a member's RBAC role within the organization (Owner only)."""
    target = db.scalar(
        select(Membership)
        .join(User, User.id == Membership.user_id)
        .options(selectinload(Membership.user))
        .where(
            Membership.organization_id == actor_membership.organization_id,
            User.uuid == member_user_id,
        )
    )
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Membership not found",
        )

    if (
        target.role == MembershipRole.OWNER
        and payload.role != MembershipRole.OWNER
        and _count_owners(db, actor_membership.organization_id) <= 1
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot demote the last owner of an organization",
        )

    previous_role = target.role.value
    target.role = payload.role
    record_audit_event(
        db,
        action="member.role_updated",
        resource_type="membership",
        resource_id=str(target.uuid),
        organization_id=actor_membership.organization_id,
        actor_user=actor_membership.user,
        request=request,
        details={
            "member_email": target.user.email,
            "previous_role": previous_role,
            "new_role": payload.role.value,
        },
    )
    db.commit()
    db.refresh(target)
    return _to_member_response(target)


@router.delete("/{org_id}/members/{member_user_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_organization_member(
    member_user_id: uuid.UUID,
    request: Request,
    actor_membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> Response:
    """Remove a member from the organization or allow a member to leave."""
    target = db.scalar(
        select(Membership)
        .join(User, User.id == Membership.user_id)
        .options(selectinload(Membership.user))
        .where(
            Membership.organization_id == actor_membership.organization_id,
            User.uuid == member_user_id,
        )
    )
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Membership not found",
        )

    is_self = actor_membership.user_id == target.user_id
    if not is_self:
        if actor_membership.role not in (MembershipRole.OWNER, MembershipRole.ADMIN):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient organization permissions",
            )
        if actor_membership.role == MembershipRole.ADMIN and target.role in (
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admins cannot remove owners or other admins",
            )

    if (
        target.role == MembershipRole.OWNER
        and _count_owners(db, actor_membership.organization_id) <= 1
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot remove the last owner of an organization",
        )

    record_audit_event(
        db,
        action="member.removed",
        resource_type="membership",
        resource_id=str(target.uuid),
        organization_id=actor_membership.organization_id,
        actor_user=actor_membership.user,
        request=request,
        details={"member_email": target.user.email, "self_leave": is_self},
    )
    db.delete(target)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
