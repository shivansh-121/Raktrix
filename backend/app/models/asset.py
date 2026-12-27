"""Asset ORM model for monitored repositories, databases, APIs, services, and AI apps."""

import enum
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

from sqlalchemy import DateTime, Enum, ForeignKey, Index, JSON, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base

if TYPE_CHECKING:
    from app.models.organization import Organization


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AssetType(str, enum.Enum):
    """Supported infrastructure asset categories."""

    REPOSITORY = "repository"
    DATABASE = "database"
    BACKEND_SERVICE = "backend_service"
    API = "api"
    AI_APPLICATION = "ai_application"


class AssetEnvironment(str, enum.Enum):
    """Deployment environment classification."""

    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"


class AssetCriticality(str, enum.Enum):
    """Business/security criticality rating."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class AssetStatus(str, enum.Enum):
    """Operational monitoring state of an asset."""

    ACTIVE = "active"
    INACTIVE = "inactive"
    PENDING_CONNECTION = "pending_connection"


def _enum_values(enum_cls: type[enum.Enum]) -> list[str]:
    return [str(item.value) for item in enum_cls]


class Asset(Base):
    """Tenant-owned software or infrastructure asset registered in Raktrix."""

    __tablename__ = "assets"
    __table_args__ = (
        Index("ix_assets_org_type", "organization_id", "asset_type"),
        Index("ix_assets_org_criticality", "organization_id", "criticality"),
    )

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
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    asset_type: Mapped[AssetType] = mapped_column(
        Enum(AssetType, values_callable=_enum_values),
        nullable=False,
    )
    environment: Mapped[AssetEnvironment] = mapped_column(
        Enum(AssetEnvironment, values_callable=_enum_values),
        default=AssetEnvironment.PRODUCTION,
        nullable=False,
    )
    criticality: Mapped[AssetCriticality] = mapped_column(
        Enum(AssetCriticality, values_callable=_enum_values),
        default=AssetCriticality.MEDIUM,
        nullable=False,
    )
    status: Mapped[AssetStatus] = mapped_column(
        Enum(AssetStatus, values_callable=_enum_values),
        default=AssetStatus.PENDING_CONNECTION,
        nullable=False,
    )
    identifier: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    metadata_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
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

    organization: Mapped["Organization"] = relationship(back_populates="assets")
