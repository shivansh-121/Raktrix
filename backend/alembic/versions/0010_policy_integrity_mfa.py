"""Add MFA-session marker and policy integrity hash.

Revision ID: 0010_policy_integrity_mfa
Revises: 0009_email_otp_2fa
Create Date: 2026-12-28 02:20:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0010_policy_integrity_mfa"
down_revision: str | Sequence[str] | None = "0009_email_otp_2fa"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("refresh_tokens") as batch_op:
        batch_op.add_column(
            sa.Column(
                "mfa_verified",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
        )
    with op.batch_alter_table("security_policies") as batch_op:
        batch_op.add_column(sa.Column("integrity_hash", sa.String(length=64), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("security_policies") as batch_op:
        batch_op.drop_column("integrity_hash")
    with op.batch_alter_table("refresh_tokens") as batch_op:
        batch_op.drop_column("mfa_verified")
