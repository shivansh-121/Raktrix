"""VAPID key derivation and tenant web-push delivery."""

import base64
import hashlib
import json
from typing import Any

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from py_vapid import Vapid02
from pywebpush import WebPushException, webpush
from requests import RequestException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import get_logger
from app.models.governance import Notification
from app.models.membership import Membership
from app.models.mobile_push import PushSubscription

logger = get_logger("push")


def _vapid_key() -> Vapid02:
    seed = hashlib.sha256(
        f"raktrix-vapid-v1:{settings.SECRET_KEY}".encode()
    ).digest()
    private_raw = base64.urlsafe_b64encode(seed).rstrip(b"=")
    return Vapid02.from_raw(private_raw)


def get_vapid_public_key() -> str:
    """Return the browser-compatible VAPID public key."""
    public_bytes = _vapid_key().public_key.public_bytes(
        Encoding.X962,
        PublicFormat.UncompressedPoint,
    )
    return base64.urlsafe_b64encode(public_bytes).rstrip(b"=").decode()


def _subscription_info(subscription: PushSubscription) -> dict[str, Any]:
    return {
        "endpoint": subscription.endpoint,
        "keys": {
            "p256dh": subscription.p256dh,
            "auth": subscription.auth,
        },
    }


def deliver_notification(
    db: Session,
    *,
    organization_id: int,
    notification: Notification,
) -> int:
    """Deliver one notification to subscribed organization members."""
    subscriptions = db.scalars(
        select(PushSubscription)
        .join(Membership, Membership.user_id == PushSubscription.user_id)
        .where(Membership.organization_id == organization_id)
    ).all()
    payload = json.dumps(
        {
            "title": notification.title,
            "body": notification.message,
            "severity": notification.severity,
            "url": "/",
        }
    )
    delivered = 0
    for subscription in subscriptions:
        try:
            webpush(
                subscription_info=_subscription_info(subscription),
                data=payload,
                vapid_private_key=_vapid_key(),
                vapid_claims={"sub": "mailto:security@raktrix.local"},
                ttl=3600,
            )
            delivered += 1
        except WebPushException as exc:
            status_code = exc.response.status_code if exc.response is not None else None
            if status_code in (404, 410):
                db.delete(subscription)
                db.flush()
            else:
                logger.warning(
                    "Web push delivery failed",
                    extra={
                        "extra_fields": {
                            "status_code": status_code,
                            "endpoint": subscription.endpoint,
                        }
                    },
                )
        except RequestException as exc:
            logger.warning(
                "Web push network failure",
                extra={"extra_fields": {"error": str(exc)}},
            )
    return delivered


def deliver_pending_notifications(db: Session, notification_ids: list[Any]) -> int:
    """Deliver queued notifications after their database transaction commits."""
    notifications = db.scalars(
        select(Notification).where(Notification.uuid.in_(notification_ids))
    ).all()
    delivered = 0
    for notification in notifications:
        delivered += deliver_notification(
            db,
            organization_id=notification.organization_id,
            notification=notification,
        )
    return delivered
