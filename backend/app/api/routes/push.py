"""Web push subscription and VAPID routes."""

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_org_membership
from app.database.session import get_db
from app.models.membership import Membership
from app.models.mobile_push import PushSubscription
from app.schemas.mobile_push import (
    PushPublicKeyResponse,
    PushSubscriptionCreate,
    PushSubscriptionDelete,
)
from app.services.push_delivery import get_vapid_public_key

router = APIRouter(prefix="/push", tags=["push"])


@router.get("/vapid-public-key", response_model=PushPublicKeyResponse)
def vapid_public_key() -> PushPublicKeyResponse:
    return PushPublicKeyResponse(public_key=get_vapid_public_key())


@router.post(
    "/organizations/{org_id}/subscriptions",
    status_code=status.HTTP_201_CREATED,
)
def subscribe_to_push(
    payload: PushSubscriptionCreate,
    request: Request,
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    existing = db.scalar(
        select(PushSubscription).where(
            PushSubscription.user_id == membership.user_id,
            PushSubscription.endpoint == payload.endpoint,
        )
    )
    subscription = existing or PushSubscription(
        user_id=membership.user_id,
        endpoint=payload.endpoint,
    )
    subscription.p256dh = payload.p256dh
    subscription.auth = payload.auth
    subscription.user_agent = request.headers.get("user-agent")
    db.add(subscription)
    db.commit()
    return {"status": "subscribed"}


@router.delete("/organizations/{org_id}/subscriptions")
def unsubscribe_from_push(
    payload: PushSubscriptionDelete,
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    subscription = db.scalar(
        select(PushSubscription).where(
            PushSubscription.user_id == membership.user_id,
            PushSubscription.endpoint == payload.endpoint,
        )
    )
    if subscription is not None:
        db.delete(subscription)
        db.commit()
    return {"status": "unsubscribed"}
