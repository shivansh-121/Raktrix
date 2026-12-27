"""External security integration ORM model (e.g., GitHub App)."""

import enum
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

from sqlalchemy import DateTime, Enum, ForeignKey, JSON, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base

if TYPE_CHECKING:
    from app.models.organization import Organization


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class IntegrationProvider(str, enum.Enum):
    """Supported integration providers."""

    GITHUB_APP = "github_app"


class IntegrationStatus(str, enum.Enum):
    """Honest operational status of an integration."""

    AWAITING_CONFIGURATION = "awaiting_configuration"
    CONNECTED = "connected"
    DISCONNECTED = "disconnected"
    ERROR = "error"


def _enum_values(enum_cls: type[enum.Enum]) -> list[str]:
    return [str(item.value) for item in enum_cls]


class Integration(Base):
    """Tenant-owned external integration metadata (secrets never stored in plaintext)."""

    __tablename__ = "integrations"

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
    provider: Mapped[IntegrationProvider] = mapped_column(
        Enum(IntegrationProvider, values_callable=_enum_values),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    account_login: Mapped[str | None] = mapped_column(String(255), nullable=True)
    external_installation_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    status: Mapped[IntegrationStatus] = mapped_column(
        Enum(IntegrationStatus, values_callable=_enum_values),
        default=IntegrationStatus.AWAITING_CONFIGURATION,
        nullable=False,
    )
    permissions_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    config_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    last_verified_at: Mapped[datetime | None] = mapped_column(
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

    organization: Mapped["Organization"] = relationship(back_populates="integrations")
