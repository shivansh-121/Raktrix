"""BackendService ORM model for API & backend runtime security telemetry."""

import enum
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

from sqlalchemy import DateTime, Enum, ForeignKey, Integer, JSON, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base

if TYPE_CHECKING:
    from app.models.organization import Organization


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _enum_values(enum_cls: type[enum.Enum]) -> list[str]:
    return [str(item.value) for item in enum_cls]


class BackendServiceStatus(str, enum.Enum):
    """Operational telemetry state for a monitored backend API."""

    ACTIVE = "active"
    AWAITING_TELEMETRY = "awaiting_telemetry"
    ERROR = "error"


class BackendService(Base):
    """Registered backend application/API monitored via Raktrix security middleware."""

    __tablename__ = "backend_services"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    uuid: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        default=uuid4,
        unique=True,
        index=True,
        nullable=False,
    )
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    asset_id: Mapped[int | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    base_url: Mapped[str] = mapped_column(String(512), nullable=False)
    environment: Mapped[str] = mapped_column(String(40), default="production", nullable=False)
    framework: Mapped[str] = mapped_column(String(60), default="fastapi", nullable=False)
    ingest_key_hash: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        index=True,
        nullable=False,
    )
    ingest_key_prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    status: Mapped[BackendServiceStatus] = mapped_column(
        Enum(BackendServiceStatus, values_callable=_enum_values),
        default=BackendServiceStatus.AWAITING_TELEMETRY,
        nullable=False,
    )
    request_volume_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    auth_failures_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    security_posture_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    last_telemetry_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        onupdate=_utcnow,
        nullable=False,
    )

    organization: Mapped["Organization"] = relationship(back_populates="backend_services")
