"""Phase 3 database monitoring connections and unified security_events table.

Revision ID: 0003_phase3_database_security
Revises: 0002_phase2_github_security
Create Date: 2026-12-27 06:45:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_phase3_database_security"
down_revision: str | Sequence[str] | None = "0002_phase2_github_security"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "database_connections",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("asset_id", sa.Integer(), nullable=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column(
            "engine",
            sa.Enum("postgresql", "mysql", "mongodb", "redis", name="databaseengine"),
            nullable=False,
        ),
        sa.Column("host", sa.String(length=255), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("database_name", sa.String(length=120), nullable=False),
        sa.Column("readonly_username", sa.String(length=120), nullable=False),
        sa.Column("ssl_mode", sa.String(length=40), nullable=False),
        sa.Column("credential_ref", sa.String(length=255), nullable=False),
        sa.Column("monitoring_mode", sa.String(length=50), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "active",
                "awaiting_credentials",
                "unreachable",
                "error",
                name="databaseconnectionstatus",
            ),
            nullable=False,
        ),
        sa.Column("health_summary_json", sa.JSON(), nullable=True),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_database_connections_id", "database_connections", ["id"], unique=False)
    op.create_index("ix_database_connections_uuid", "database_connections", ["uuid"], unique=True)
    op.create_index(
        "ix_database_connections_organization_id",
        "database_connections",
        ["organization_id"],
        unique=False,
    )
    op.create_index(
        "ix_database_connections_asset_id",
        "database_connections",
        ["asset_id"],
        unique=False,
    )

    op.create_table(
        "security_events",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("asset_id", sa.Integer(), nullable=True),
        sa.Column(
            "source_domain",
            sa.Enum("database", "api", "ai", "github", name="securityeventdomain"),
            nullable=False,
        ),
        sa.Column("event_type", sa.String(length=120), nullable=False),
        sa.Column(
            "severity",
            sa.Enum("critical", "high", "medium", "low", name="eventseverity"),
            nullable=False,
        ),
        sa.Column("detection_source", sa.String(length=80), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("actor", sa.String(length=255), nullable=True),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("raw_summary_redacted", sa.JSON(), nullable=True),
        sa.Column(
            "investigation_status",
            sa.Enum(
                "open",
                "investigating",
                "resolved",
                "dismissed",
                name="investigationstatus",
            ),
            nullable=False,
        ),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_security_events_id", "security_events", ["id"], unique=False)
    op.create_index("ix_security_events_uuid", "security_events", ["uuid"], unique=True)
    op.create_index(
        "ix_security_events_organization_id",
        "security_events",
        ["organization_id"],
        unique=False,
    )
    op.create_index("ix_security_events_asset_id", "security_events", ["asset_id"], unique=False)
    op.create_index(
        "ix_security_events_source_domain",
        "security_events",
        ["source_domain"],
        unique=False,
    )
    op.create_index(
        "ix_security_events_event_type",
        "security_events",
        ["event_type"],
        unique=False,
    )
    op.create_index(
        "ix_security_events_severity",
        "security_events",
        ["severity"],
        unique=False,
    )
    op.create_index(
        "ix_security_events_occurred_at",
        "security_events",
        ["occurred_at"],
        unique=False,
    )
    op.create_index(
        "ix_sec_events_org_domain_time",
        "security_events",
        ["organization_id", "source_domain", "occurred_at"],
        unique=False,
    )

    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in ("database_connections", "security_events"):
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
            op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")
            op.execute(
                f"""
                CREATE POLICY {table}_tenant_isolation ON {table}
                USING (
                    NULLIF(current_setting('app.current_org_id', true), '') IS NULL
                    OR organization_id = (
                        SELECT id FROM organizations
                        WHERE uuid::text = current_setting('app.current_org_id', true)
                    )
                );
                """
            )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in ("security_events", "database_connections"):
            op.execute(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON {table};")
            op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")

    op.drop_table("security_events")
    op.drop_table("database_connections")

    if bind.dialect.name == "postgresql":
        for enum_name in (
            "investigationstatus",
            "eventseverity",
            "securityeventdomain",
            "databaseconnectionstatus",
            "databaseengine",
        ):
            op.execute(f"DROP TYPE IF EXISTS {enum_name};")
