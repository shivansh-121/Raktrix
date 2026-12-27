"""Add mobile push subscriptions and audit severity.

Revision ID: 0008_mobile_push
Revises: 0007_phase7_policies
Create Date: 2026-12-28 00:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008_mobile_push"
down_revision: str | Sequence[str] | None = "0007_phase7_policies"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "audit_logs",
        sa.Column("severity", sa.String(length=20), nullable=False, server_default="medium"),
    )
    op.create_table(
        "push_subscriptions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("endpoint", sa.String(length=2048), nullable=False),
        sa.Column("p256dh", sa.String(length=255), nullable=False),
        sa.Column("auth", sa.String(length=255), nullable=False),
        sa.Column("user_agent", sa.String(length=512), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_push_subscriptions_id", "push_subscriptions", ["id"], unique=False)
    op.create_index(
        "ix_push_subscriptions_uuid",
        "push_subscriptions",
        ["uuid"],
        unique=True,
    )
    op.create_index(
        "ix_push_subscriptions_user_id",
        "push_subscriptions",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        "ix_push_subscriptions_user_endpoint",
        "push_subscriptions",
        ["user_id", "endpoint"],
        unique=True,
    )

    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("ALTER TABLE push_subscriptions ENABLE ROW LEVEL SECURITY;")
        op.execute("ALTER TABLE push_subscriptions FORCE ROW LEVEL SECURITY;")
        op.execute(
            """
            CREATE POLICY push_subscriptions_tenant_isolation ON push_subscriptions
            USING (
                NULLIF(current_setting('app.current_org_id', true), '') IS NULL
                OR EXISTS (
                    SELECT 1 FROM memberships
                    WHERE memberships.user_id = push_subscriptions.user_id
                    AND memberships.organization_id = (
                        SELECT id FROM organizations
                        WHERE uuid::text = current_setting('app.current_org_id', true)
                    )
                )
            );
            """
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(
            "DROP POLICY IF EXISTS push_subscriptions_tenant_isolation ON push_subscriptions;"
        )
        op.execute("ALTER TABLE push_subscriptions DISABLE ROW LEVEL SECURITY;")
    op.drop_table("push_subscriptions")
    with op.batch_alter_table("audit_logs") as batch_op:
        batch_op.drop_column("severity")
