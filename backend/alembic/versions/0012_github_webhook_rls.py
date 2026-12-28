
"""Secure GitHub webhook tenant resolution and delivery isolation.

Revision ID: 0012_github_webhook_rls
Revises: 0011_rls_fail_closed
"""

from collections.abc import Sequence

from alembic import op


revision: str = "0012_github_webhook_rls"
down_revision: str | Sequence[str] | None = "0011_rls_fail_closed"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()

    if bind.dialect.name != "postgresql":
        return

    # Remove the earlier broad integration lookup policy, if present.
    op.execute(
        """
        DROP POLICY IF EXISTS
        integrations_github_installation_lookup
        ON integrations
        """
    )

    # Enforce one GitHub installation per Raktrix organization.
    op.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS
        uq_integrations_github_installation_id
        ON integrations (external_installation_id)
        WHERE provider = 'github_app'
          AND external_installation_id IS NOT NULL
          AND TRIM(external_installation_id) <> ''
        """
    )

    # Minimal global routing registry. It stores only the GitHub
    # installation ID and its owning Raktrix organization.
    # It intentionally has no tenant RLS because webhook routing
    # must resolve the tenant before tenant context exists.
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS github_installation_registry (
            installation_id VARCHAR(120) PRIMARY KEY,
            organization_id INTEGER NOT NULL
                REFERENCES organizations(id) ON DELETE CASCADE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
        """
    )

    op.execute(
        """
        COMMENT ON TABLE github_installation_registry IS
        'Minimal control-plane routing map from GitHub installation IDs to Raktrix organizations.'
        """
    )

    # Backfill existing registered installations.
    op.execute(
        """
        INSERT INTO github_installation_registry (
            installation_id,
            organization_id
        )
        SELECT
            TRIM(external_installation_id),
            organization_id
        FROM integrations
        WHERE provider = 'github_app'
          AND external_installation_id IS NOT NULL
          AND TRIM(external_installation_id) <> ''
        ON CONFLICT (installation_id) DO NOTHING
        """
    )

    # Webhook deliveries are visible only within their owning tenant.
    op.execute(
        """
        ALTER TABLE webhook_deliveries
        ENABLE ROW LEVEL SECURITY
        """
    )

    op.execute(
        """
        ALTER TABLE webhook_deliveries
        FORCE ROW LEVEL SECURITY
        """
    )

    op.execute(
        """
        DROP POLICY IF EXISTS
        webhook_deliveries_tenant_isolation
        ON webhook_deliveries
        """
    )

    op.execute(
        """
        CREATE POLICY webhook_deliveries_tenant_isolation
        ON webhook_deliveries
        FOR ALL
        USING (
            organization_id = (
                SELECT o.id
                FROM organizations AS o
                WHERE o.uuid::text =
                    NULLIF(
                        current_setting('app.current_org_id', true),
                        ''
                    )
            )
        )
        WITH CHECK (
            organization_id = (
                SELECT o.id
                FROM organizations AS o
                WHERE o.uuid::text =
                    NULLIF(
                        current_setting('app.current_org_id', true),
                        ''
                    )
            )
        )
        """
    )


def downgrade() -> None:
    raise RuntimeError(
        "Unsafe downgrade blocked. Restore a verified database backup "
        "if rollback is absolutely necessary."
    )
