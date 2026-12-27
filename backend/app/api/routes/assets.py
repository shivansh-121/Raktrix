"""Tenant-scoped asset inventory management routes."""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_org_membership, require_org_roles
from app.database.session import get_db
from app.models.asset import Asset, AssetCriticality, AssetEnvironment, AssetType
from app.models.membership import Membership, MembershipRole
from app.schemas.asset import AssetCreate, AssetResponse, AssetUpdate
from app.services.audit import record_audit_event

router = APIRouter(prefix="/organizations/{org_id}/assets", tags=["assets"])


def _to_asset_response(asset: Asset, org_uuid: uuid.UUID) -> AssetResponse:
    return AssetResponse(
        id=asset.uuid,
        organization_id=org_uuid,
        name=asset.name,
        asset_type=asset.asset_type,
        environment=asset.environment,
        criticality=asset.criticality,
        status=asset.status,
        identifier=asset.identifier,
        description=asset.description,
        metadata_json=asset.metadata_json,
        last_seen_at=asset.last_seen_at,
        created_at=asset.created_at,
        updated_at=asset.updated_at,
    )


def _get_tenant_asset(db: Session, organization_id: int, asset_uuid: uuid.UUID) -> Asset:
    asset = db.scalar(
        select(Asset).where(
            Asset.organization_id == organization_id,
            Asset.uuid == asset_uuid,
        )
    )
    if asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Asset not found",
        )
    return asset


@router.get("", response_model=list[AssetResponse])
def list_assets(
    asset_type: AssetType | None = None,
    environment: AssetEnvironment | None = None,
    criticality: AssetCriticality | None = None,
    search: str | None = Query(default=None, max_length=120),
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> list[AssetResponse]:
    """List monitored assets registered for the active organization."""
    stmt = select(Asset).where(Asset.organization_id == membership.organization_id)
    if asset_type is not None:
        stmt = stmt.where(Asset.asset_type == asset_type)
    if environment is not None:
        stmt = stmt.where(Asset.environment == environment)
    if criticality is not None:
        stmt = stmt.where(Asset.criticality == criticality)
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                Asset.name.ilike(pattern),
                Asset.identifier.ilike(pattern),
            )
        )

    assets = db.scalars(stmt.order_by(Asset.created_at.desc())).all()
    org_uuid = membership.organization.uuid
    return [_to_asset_response(asset, org_uuid) for asset in assets]


@router.post("", response_model=AssetResponse, status_code=status.HTTP_201_CREATED)
def create_asset(
    payload: AssetCreate,
    request: Request,
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.DEVELOPER,
        )
    ),
    db: Session = Depends(get_db),
) -> AssetResponse:
    """Register a new infrastructure asset in the active organization."""
    asset = Asset(
        organization_id=membership.organization_id,
        name=payload.name.strip(),
        asset_type=payload.asset_type,
        environment=payload.environment,
        criticality=payload.criticality,
        status=payload.status,
        identifier=payload.identifier.strip(),
        description=payload.description,
        metadata_json=payload.metadata_json,
        created_by_user_id=membership.user_id,
    )
    db.add(asset)
    db.flush()

    record_audit_event(
        db,
        action="asset.created",
        resource_type="asset",
        resource_id=str(asset.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={
            "name": asset.name,
            "asset_type": asset.asset_type.value,
            "environment": asset.environment.value,
            "criticality": asset.criticality.value,
        },
    )
    db.commit()
    db.refresh(asset)
    return _to_asset_response(asset, membership.organization.uuid)


@router.get("/{asset_id}", response_model=AssetResponse)
def get_asset(
    asset_id: uuid.UUID,
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> AssetResponse:
    """Fetch a single tenant-owned asset by UUID."""
    asset = _get_tenant_asset(db, membership.organization_id, asset_id)
    return _to_asset_response(asset, membership.organization.uuid)


@router.patch("/{asset_id}", response_model=AssetResponse)
def update_asset(
    asset_id: uuid.UUID,
    payload: AssetUpdate,
    request: Request,
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.DEVELOPER,
        )
    ),
    db: Session = Depends(get_db),
) -> AssetResponse:
    """Update an existing tenant-owned asset."""
    asset = _get_tenant_asset(db, membership.organization_id, asset_id)
    updates = payload.model_dump(exclude_none=True)
    for field, value in updates.items():
        if isinstance(value, str):
            value = value.strip()
        setattr(asset, field, value)

    record_audit_event(
        db,
        action="asset.updated",
        resource_type="asset",
        resource_id=str(asset.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"updated_fields": sorted(updates.keys())},
    )
    db.commit()
    db.refresh(asset)
    return _to_asset_response(asset, membership.organization.uuid)


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(
    asset_id: uuid.UUID,
    request: Request,
    membership: Membership = Depends(require_org_roles(MembershipRole.OWNER, MembershipRole.ADMIN)),
    db: Session = Depends(get_db),
) -> Response:
    """Delete an asset from the active organization (Owner or Admin only)."""
    asset = _get_tenant_asset(db, membership.organization_id, asset_id)
    record_audit_event(
        db,
        action="asset.deleted",
        resource_type="asset",
        resource_id=str(asset.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"name": asset.name, "asset_type": asset.asset_type.value},
    )
    db.delete(asset)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
