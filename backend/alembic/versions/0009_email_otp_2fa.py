"""Add email OTP challenges and per-user 2FA setting.

Revision ID: 0009_email_otp_2fa
Revises: 0008_mobile_push
Create Date: 2026-12-28 02:05:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009_email_otp_2fa"
down_revision: str | Sequence[str] | None = "0008_mobile_push"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(
            sa.Column(
                "two_factor_enabled",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
        )

    op.create_table(
        "email_otp_challenges",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_email_otp_challenges_id",
        "email_otp_challenges",
        ["id"],
        unique=False,
    )
    op.create_index(
        "ix_email_otp_challenges_uuid",
        "email_otp_challenges",
        ["uuid"],
        unique=True,
    )
    op.create_index(
        "ix_email_otp_challenges_user_id",
        "email_otp_challenges",
        ["user_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("email_otp_challenges")
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("two_factor_enabled")
