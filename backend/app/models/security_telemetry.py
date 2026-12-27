"""Database connection and unified SecurityEvent ORM models."""

import enum
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

from sqlalchemy import DateTime, Enum, ForeignKey, Index, Integer, JSON, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base

if TYPE_CHECKING:
    from app.models.organization import Organization


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _enum_values(enum_cls: type[enum.Enum]) -> list[str]:
    return [str(item.value) for item in enum_cls]


class DatabaseEngine(str, enum.Enum):
    """Supported database engine types."""

    POSTGRESQL = "postgresql"
    MYSQL = "mysql"
    MONGODB = "mongodb"
    REDIS = "redis"


class DatabaseConnectionStatus(str, enum.Enum):
    """Operational monitoring status for a database connection."""

    ACTIVE = "active"
    AWAITING_CREDENTIALS = "awaiting_credentials"
    UNREACHABLE = "unreachable"
    ERROR = "error"


class SecurityEventDomain(str, enum.Enum):
    """Platform security domain emitting a SecurityEvent."""

    DATABASE = "database"
    API = "api"
    AI = "ai"
    GITHUB = "github"


class EventSeverity(str, enum.Enum):
    """Normalized severity for runtime security events."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class InvestigationStatus(str, enum.Enum):
    """Triage status for a security event."""

    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    DISMISSED = "dismissed"


class DatabaseConnection(Base):
    """Monitored database metadata storing secret references only (never raw passwords)."""

    __tablename__ = "database_connections"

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
    engine: Mapped[DatabaseEngine] = mapped_column(
        Enum(DatabaseEngine, values_callable=_enum_values),
        default=DatabaseEngine.POSTGRESQL,
        nullable=False,
    )
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, default=5432, nullable=False)
    database_name: Mapped[str] = mapped_column(String(120), nullable=False)
    readonly_username: Mapped[str] = mapped_column(String(120), nullable=False)
    ssl_mode: Mapped[str] = mapped_column(String(40), default="require", nullable=False)
    credential_ref: Mapped[str] = mapped_column(String(255), nullable=False)
    monitoring_mode: Mapped[str] = mapped_column(
        String(50),
        default="customer_agent",
        nullable=False,
    )
    status: Mapped[DatabaseConnectionStatus] = mapped_column(
        Enum(DatabaseConnectionStatus, values_callable=_enum_values),
        default=DatabaseConnectionStatus.AWAITING_CREDENTIALS,
        nullable=False,
    )
    health_summary_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(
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

    organization: Mapped["Organization"] = relationship(back_populates="database_connections")


class SecurityEvent(Base):
    """Normalized runtime security telemetry across database, API, and AI modules."""

    __tablename__ = "security_events"
    __table_args__ = (
        Index("ix_sec_events_org_domain_time", "organization_id", "source_domain", "occurred_at"),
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
    asset_id: Mapped[int | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    source_domain: Mapped[SecurityEventDomain] = mapped_column(
        Enum(SecurityEventDomain, values_callable=_enum_values),
        nullable=False,
        index=True,
    )
    event_type: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    severity: Mapped[EventSeverity] = mapped_column(
        Enum(EventSeverity, values_callable=_enum_values),
        nullable=False,
        index=True,
    )
    detection_source: Mapped[str] = mapped_column(String(80), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    actor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    raw_summary_redacted: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    investigation_status: Mapped[InvestigationStatus] = mapped_column(
        Enum(InvestigationStatus, values_callable=_enum_values),
        default=InvestigationStatus.OPEN,
        nullable=False,
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        nullable=False,
    )

    organization: Mapped["Organization"] = relationship(back_populates="security_events")
