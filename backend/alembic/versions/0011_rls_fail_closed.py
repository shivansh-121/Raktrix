
"""Fix tenant RLS policies to fail closed.

Revision ID: 0011_rls_fail_closed
Revises: 0010_policy_integrity_mfa
"""

from collections.abc import Sequence

from alembic import op


revision: str = "0011_rls_fail_closed"
down_revision: str | Sequence[str] | None = "0010_policy_integrity_mfa"
branch_labels = None
depends_on = None


# Tables that directly contain organization_id.
TENANT_TABLES = (
    "assets",
    "audit_logs",
    "integrations",
    "repositories",
    "scan_runs",
    "vulnerabilities",
    "security_findings",
    "database_connections",
    "security_events",
    "backend_services",
    "incidents",
    "agents",
    "agent_enrollments",
    "security_policies",
    "notifications",
)


def upgrade() -> None:
    bind = op.get_bind()

    if bind.dialect.name != "postgresql":
        return

    # Missing or invalid tenant context now matches no organization.
    # Global audit records with NULL organization_id are also hidden
    # from ordinary tenant access.

    tenant_condition = """
        organization_id = (
            SELECT o.id
            FROM organizations AS o
            WHERE o.uuid::text =
                NULLIF(
                    current_setting('app.current_org_id', true),
                    ''
                )
        )
    """

    for table in TENANT_TABLES:
        policy_name = f"{table}_tenant_isolation"

        # Replace the existing fail-open policy.
        op.execute(
            f"DROP POLICY IF EXISTS {policy_name} ON {table}"
        )

        op.execute(
            f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"
        )

        op.execute(
            f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"
        )

        op.execute(
            f"""
            CREATE POLICY {policy_name}
            ON {table}
            FOR ALL
            USING ({tenant_condition})
            WITH CHECK ({tenant_condition})
            """
        )

    # push_subscriptions has no organization_id column.
    # Its organization ownership is determined through memberships.
    op.execute(
        """
        DROP POLICY IF EXISTS
        push_subscriptions_tenant_isolation
        ON push_subscriptions
        """
    )

    op.execute(
        """
        ALTER TABLE push_subscriptions
        ENABLE ROW LEVEL SECURITY
        """
    )

    op.execute(
        """
        ALTER TABLE push_subscriptions
        FORCE ROW LEVEL SECURITY
        """
    )

    subscription_condition = """
        EXISTS (
            SELECT 1
            FROM memberships AS m
            JOIN organizations AS o
              ON o.id = m.organization_id
            WHERE m.user_id = push_subscriptions.user_id
              AND o.uuid::text =
                  NULLIF(
                      current_setting('app.current_org_id', true),
                      ''
                  )
        )
    """

    op.execute(
        f"""
        CREATE POLICY push_subscriptions_tenant_isolation
        ON push_subscriptions
        FOR ALL
        USING ({subscription_condition})
        WITH CHECK ({subscription_condition})
        """
    )


def downgrade() -> None:
    # Intentionally prevent rollback to the vulnerable fail-open
    # policies. A security migration must not silently weaken isolation.
    raise RuntimeError(
        "Unsafe downgrade blocked. Restore a verified database backup "
        "if rollback is absolutely necessary."
    )
