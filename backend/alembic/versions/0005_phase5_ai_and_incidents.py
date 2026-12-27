"""Phase 5 incidents table migration.

Revision ID: 0005_phase5_ai_and_incidents
Revises: 0004_phase4_api_security
Create Date: 2026-12-27 07:05:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_phase5_ai_and_incidents"
down_revision: str | Sequence[str] | None = "0004_phase4_api_security"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "incidents",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("correlation_key", sa.String(length=160), nullable=True),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("category", sa.String(length=100), nullable=False),
        sa.Column(
            "severity",
            sa.Enum("critical", "high", "medium", "low", name="incidentseverity"),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.Enum("active", "investigating", "resolved", "dismissed", name="incidentstatus"),
            nullable=False,
        ),
        sa.Column("detection_source", sa.String(length=80), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("affected_assets_json", sa.JSON(), nullable=False),
        sa.Column("evidence_refs_json", sa.JSON(), nullable=False),
        sa.Column("ai_investigation_json", sa.JSON(), nullable=True),
        sa.Column("assigned_analyst_email", sa.String(length=255), nullable=True),
        sa.Column("remediation_steps", sa.Text(), nullable=True),
        sa.Column("investigation_notes", sa.Text(), nullable=True),
        sa.Column("first_detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_incidents_id", "incidents", ["id"], unique=False)
    op.create_index("ix_incidents_uuid", "incidents", ["uuid"], unique=True)
    op.create_index("ix_incidents_organization_id", "incidents", ["organization_id"], unique=False)
    op.create_index("ix_incidents_correlation_key", "incidents", ["correlation_key"], unique=False)
    op.create_index(
        "ix_incidents_org_status_sev",
        "incidents",
        ["organization_id", "status", "severity"],
        unique=False,
    )

    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;")
        op.execute("ALTER TABLE incidents FORCE ROW LEVEL SECURITY;")
        op.execute(
            """
            CREATE POLICY incidents_tenant_isolation ON incidents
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
        op.execute("DROP POLICY IF EXISTS incidents_tenant_isolation ON incidents;")
        op.execute("ALTER TABLE incidents DISABLE ROW LEVEL SECURITY;")

    op.drop_table("incidents")
    if bind.dialect.name == "postgresql":
        for enum_name in ("incidentstatus", "incidentseverity"):
            op.execute(f"DROP TYPE IF EXISTS {enum_name};")
