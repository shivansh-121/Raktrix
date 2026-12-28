
"""Synchronous SQLAlchemy engine, session lifecycle, and tenant context helpers."""

import uuid
from collections.abc import Generator
from typing import Any

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.database.base import Base


is_sqlite = settings.is_sqlite

connect_args: dict[str, Any] = (
    {"check_same_thread": False} if is_sqlite else {}
)

engine = create_engine(
    settings.DATABASE_URL,
    connect_args=connect_args,
    pool_pre_ping=True,
)


if is_sqlite:

    @event.listens_for(engine, "connect")
    def _enable_sqlite_foreign_keys(
        dbapi_connection: Any,
        _connection_record: Any,
    ) -> None:
        """Ensure SQLite enforces foreign key constraints and cascade deletes."""
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


class RaktrixSession(Session):
    """Session that delivers queued push notifications after a successful commit."""

    def commit(self) -> None:
        pending = self.info.get("push_pending", [])

        super().commit()

        if not pending:
            return

        self.info.pop("push_pending", None)

        try:
            from app.services.push_delivery import (
                deliver_pending_notifications,
            )

            deliver_pending_notifications(self, pending)
            super().commit()

        except Exception:
            self.rollback()

            from app.core.logging import get_logger

            get_logger("database").error(
                "Post-commit push delivery failed",
                extra={
                    "extra_fields": {
                        "pending_count": len(pending),
                    }
                },
            )


SessionLocal = sessionmaker(
    class_=RaktrixSession,
    autocommit=False,
    autoflush=False,
    bind=engine,
)


def get_db() -> Generator[Session, None, None]:
    """Yield a synchronous database session for a FastAPI request."""
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()


def set_tenant_context(
    db: Session,
    org_uuid: uuid.UUID | str | None,
) -> None:
    """Bind the active organization UUID to PostgreSQL transaction-local RLS."""
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        value = str(org_uuid) if org_uuid is not None else ""

        db.execute(
            text(
                "SELECT set_config("
                "'app.current_org_id', :org_id, true"
                ")"
            ),
            {"org_id": value},
        )


def set_github_installation_context(
    db: Session,
    installation_id: str | None,
) -> None:
    """Bind a GitHub installation ID for transaction-local webhook lookup."""
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        value = installation_id.strip() if installation_id else ""

        db.execute(
            text(
                "SELECT set_config("
                "'app.github_installation_id', :installation_id, true"
                ")"
            ),
            {"installation_id": value},
        )


def check_database_health() -> tuple[bool, str]:
    """Verify active database connectivity with a lightweight probe query."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))

        return True, "connected"

    except Exception:
        return False, "unavailable"


def create_tables() -> None:
    """Optional dev-only table creation helper (production uses Alembic migrations)."""
    import app.models  # noqa: F401

    Base.metadata.create_all(bind=engine)
