"""Phase 4 backend_services table migration.

Revision ID: 0004_phase4_api_security
Revises: 0003_phase3_database_security
Create Date: 2026-12-27 06:55:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_phase4_api_security"
down_revision: str | Sequence[str] | None = "0003_phase3_database_security"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "backend_services",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("asset_id", sa.Integer(), nullable=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("base_url", sa.String(length=512), nullable=False),
        sa.Column("environment", sa.String(length=40), nullable=False),
        sa.Column("framework", sa.String(length=60), nullable=False),
        sa.Column("ingest_key_hash", sa.String(length=64), nullable=False),
        sa.Column("ingest_key_prefix", sa.String(length=24), nullable=False),
        sa.Column(
            "status",
            sa.Enum("active", "awaiting_telemetry", "error", name="backendservicestatus"),
            nullable=False,
        ),
        sa.Column("request_volume_total", sa.Integer(), nullable=False),
        sa.Column("auth_failures_total", sa.Integer(), nullable=False),
        sa.Column("security_posture_json", sa.JSON(), nullable=True),
        sa.Column("last_telemetry_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_backend_services_id", "backend_services", ["id"], unique=False)
    op.create_index("ix_backend_services_uuid", "backend_services", ["uuid"], unique=True)
    op.create_index(
        "ix_backend_services_organization_id",
        "backend_services",
        ["organization_id"],
        unique=False,
    )
    op.create_index("ix_backend_services_asset_id", "backend_services", ["asset_id"], unique=False)
    op.create_index(
        "ix_backend_services_ingest_key_hash",
        "backend_services",
        ["ingest_key_hash"],
        unique=True,
    )

    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("ALTER TABLE backend_services ENABLE ROW LEVEL SECURITY;")
        op.execute("ALTER TABLE backend_services FORCE ROW LEVEL SECURITY;")
        op.execute(
            """
            CREATE POLICY backend_services_tenant_isolation ON backend_services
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
        op.execute("DROP POLICY IF EXISTS backend_services_tenant_isolation ON backend_services;")
        op.execute("ALTER TABLE backend_services DISABLE ROW LEVEL SECURITY;")

    op.drop_table("backend_services")
    if bind.dialect.name == "postgresql":
        op.execute("DROP TYPE IF EXISTS backendservicestatus;")
