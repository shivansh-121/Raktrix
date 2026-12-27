"""Phase 6 hybrid customer-side agent_enrollments and agents tables.

Revision ID: 0006_phase6_hybrid_agent
Revises: 0005_phase5_ai_and_incidents
Create Date: 2026-12-27 07:15:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_phase6_hybrid_agent"
down_revision: str | Sequence[str] | None = "0005_phase5_ai_and_incidents"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "agent_enrollments",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("label", sa.String(length=255), nullable=False),
        sa.Column("enrollment_token_hash", sa.String(length=64), nullable=False),
        sa.Column("token_prefix", sa.String(length=24), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by_user_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_agent_enrollments_id", "agent_enrollments", ["id"], unique=False)
    op.create_index("ix_agent_enrollments_uuid", "agent_enrollments", ["uuid"], unique=True)
    op.create_index(
        "ix_agent_enrollments_organization_id",
        "agent_enrollments",
        ["organization_id"],
        unique=False,
    )
    op.create_index(
        "ix_agent_enrollments_enrollment_token_hash",
        "agent_enrollments",
        ["enrollment_token_hash"],
        unique=True,
    )

    op.create_table(
        "agents",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("enrollment_id", sa.Integer(), nullable=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("os_platform", sa.String(length=80), nullable=False),
        sa.Column("agent_version", sa.String(length=40), nullable=False),
        sa.Column("api_key_hash", sa.String(length=64), nullable=False),
        sa.Column("api_key_prefix", sa.String(length=24), nullable=False),
        sa.Column(
            "status",
            sa.Enum("active", "offline", "revoked", name="agentstatus"),
            nullable=False,
        ),
        sa.Column("approved_config_json", sa.JSON(), nullable=False),
        sa.Column("config_signature", sa.String(length=256), nullable=False),
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["enrollment_id"], ["agent_enrollments.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_agents_id", "agents", ["id"], unique=False)
    op.create_index("ix_agents_uuid", "agents", ["uuid"], unique=True)
    op.create_index("ix_agents_organization_id", "agents", ["organization_id"], unique=False)
    op.create_index("ix_agents_api_key_hash", "agents", ["api_key_hash"], unique=True)

    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in ("agent_enrollments", "agents"):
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
        for table in ("agents", "agent_enrollments"):
            op.execute(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON {table};")
            op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")

    op.drop_table("agents")
    op.drop_table("agent_enrollments")
    if bind.dialect.name == "postgresql":
        op.execute("DROP TYPE IF EXISTS agentstatus;")
