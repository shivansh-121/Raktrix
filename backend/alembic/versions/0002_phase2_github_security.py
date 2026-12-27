"""Phase 2 GitHub security, integrations, repositories, scans, and vulnerabilities.

Revision ID: 0002_phase2_github_security
Revises: 0001_phase1_foundation
Create Date: 2026-12-27 06:35:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_phase2_github_security"
down_revision: str | Sequence[str] | None = "0001_phase1_foundation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "integrations",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column(
            "provider",
            sa.Enum("github_app", name="integrationprovider"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("account_login", sa.String(length=255), nullable=True),
        sa.Column("external_installation_id", sa.String(length=120), nullable=True),
        sa.Column(
            "status",
            sa.Enum(
                "awaiting_configuration",
                "connected",
                "disconnected",
                "error",
                name="integrationstatus",
            ),
            nullable=False,
        ),
        sa.Column("permissions_json", sa.JSON(), nullable=True),
        sa.Column("config_json", sa.JSON(), nullable=True),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_integrations_id", "integrations", ["id"], unique=False)
    op.create_index("ix_integrations_uuid", "integrations", ["uuid"], unique=True)
    op.create_index(
        "ix_integrations_organization_id",
        "integrations",
        ["organization_id"],
        unique=False,
    )

    op.create_table(
        "repositories",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("asset_id", sa.Integer(), nullable=True),
        sa.Column("integration_id", sa.Integer(), nullable=True),
        sa.Column("full_name", sa.String(length=255), nullable=False),
        sa.Column("external_repo_id", sa.String(length=120), nullable=True),
        sa.Column("default_branch", sa.String(length=120), nullable=False),
        sa.Column("local_path", sa.String(length=512), nullable=True),
        sa.Column("is_private", sa.Boolean(), nullable=False),
        sa.Column("scan_policy_json", sa.JSON(), nullable=False),
        sa.Column("last_scanned_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_scan_status", sa.String(length=60), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["integration_id"], ["integrations.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("organization_id", "full_name", name="uq_repo_org_fullname"),
    )
    op.create_index("ix_repositories_id", "repositories", ["id"], unique=False)
    op.create_index("ix_repositories_uuid", "repositories", ["uuid"], unique=True)
    op.create_index(
        "ix_repositories_organization_id",
        "repositories",
        ["organization_id"],
        unique=False,
    )
    op.create_index("ix_repositories_asset_id", "repositories", ["asset_id"], unique=False)
    op.create_index(
        "ix_repositories_integration_id",
        "repositories",
        ["integration_id"],
        unique=False,
    )

    op.create_table(
        "webhook_deliveries",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=True),
        sa.Column("provider", sa.String(length=40), nullable=False),
        sa.Column("delivery_id", sa.String(length=128), nullable=False),
        sa.Column("event_type", sa.String(length=80), nullable=False),
        sa.Column("repository_full_name", sa.String(length=255), nullable=True),
        sa.Column("signature_valid", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(length=50), nullable=False),
        sa.Column("payload_summary_json", sa.JSON(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_webhook_deliveries_id", "webhook_deliveries", ["id"], unique=False)
    op.create_index("ix_webhook_deliveries_uuid", "webhook_deliveries", ["uuid"], unique=True)
    op.create_index(
        "ix_webhook_deliveries_organization_id",
        "webhook_deliveries",
        ["organization_id"],
        unique=False,
    )
    op.create_index(
        "ix_webhook_deliveries_delivery_id",
        "webhook_deliveries",
        ["delivery_id"],
        unique=True,
    )
    op.create_index(
        "ix_webhook_deliveries_event_type",
        "webhook_deliveries",
        ["event_type"],
        unique=False,
    )
    op.create_index(
        "ix_webhook_deliveries_received_at",
        "webhook_deliveries",
        ["received_at"],
        unique=False,
    )

    op.create_table(
        "scan_runs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("repository_id", sa.Integer(), nullable=False),
        sa.Column("trigger_type", sa.String(length=40), nullable=False),
        sa.Column("pr_number", sa.Integer(), nullable=True),
        sa.Column("commit_sha", sa.String(length=64), nullable=True),
        sa.Column("branch", sa.String(length=120), nullable=True),
        sa.Column("status", sa.String(length=50), nullable=False),
        sa.Column("scanners_executed_json", sa.JSON(), nullable=False),
        sa.Column("findings_count", sa.Integer(), nullable=False),
        sa.Column("summary_json", sa.JSON(), nullable=True),
        sa.Column("pr_check_status", sa.String(length=64), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scan_runs_id", "scan_runs", ["id"], unique=False)
    op.create_index("ix_scan_runs_uuid", "scan_runs", ["uuid"], unique=True)
    op.create_index("ix_scan_runs_organization_id", "scan_runs", ["organization_id"], unique=False)
    op.create_index("ix_scan_runs_repository_id", "scan_runs", ["repository_id"], unique=False)
    op.create_index(
        "ix_scan_runs_org_created",
        "scan_runs",
        ["organization_id", "created_at"],
        unique=False,
    )

    op.create_table(
        "vulnerabilities",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("repository_id", sa.Integer(), nullable=True),
        sa.Column("asset_id", sa.Integer(), nullable=True),
        sa.Column("fingerprint", sa.String(length=128), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column(
            "category",
            sa.Enum(
                "secret_exposure",
                "sast",
                "dependency_cve",
                "iac_misconfiguration",
                name="vulnerabilitycategory",
            ),
            nullable=False,
        ),
        sa.Column(
            "severity",
            sa.Enum("critical", "high", "medium", "low", name="vulnerabilityseverity"),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.Enum("open", "in_review", "resolved", "ignored", name="vulnerabilitystatus"),
            nullable=False,
        ),
        sa.Column("scanner_source", sa.String(length=60), nullable=False),
        sa.Column("rule_id", sa.String(length=160), nullable=True),
        sa.Column("cve_id", sa.String(length=64), nullable=True),
        sa.Column("file_path", sa.String(length=512), nullable=True),
        sa.Column("line_number", sa.Integer(), nullable=True),
        sa.Column("code_snippet_redacted", sa.Text(), nullable=True),
        sa.Column("remediation_guidance", sa.Text(), nullable=True),
        sa.Column("first_detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("organization_id", "fingerprint", name="uq_vuln_org_fingerprint"),
    )
    op.create_index("ix_vulnerabilities_id", "vulnerabilities", ["id"], unique=False)
    op.create_index("ix_vulnerabilities_uuid", "vulnerabilities", ["uuid"], unique=True)
    op.create_index(
        "ix_vulnerabilities_organization_id",
        "vulnerabilities",
        ["organization_id"],
        unique=False,
    )
    op.create_index(
        "ix_vulnerabilities_repository_id",
        "vulnerabilities",
        ["repository_id"],
        unique=False,
    )
    op.create_index("ix_vulnerabilities_asset_id", "vulnerabilities", ["asset_id"], unique=False)
    op.create_index("ix_vulnerabilities_fingerprint", "vulnerabilities", ["fingerprint"], unique=False)
    op.create_index(
        "ix_vulns_org_sev_status",
        "vulnerabilities",
        ["organization_id", "severity", "status"],
        unique=False,
    )

    op.create_table(
        "security_findings",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("scan_run_id", sa.Integer(), nullable=False),
        sa.Column("vulnerability_id", sa.Integer(), nullable=False),
        sa.Column("detection_type", sa.String(length=60), nullable=False),
        sa.Column("scanner_source", sa.String(length=60), nullable=False),
        sa.Column("evidence_json", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_run_id"], ["scan_runs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_security_findings_id", "security_findings", ["id"], unique=False)
    op.create_index("ix_security_findings_uuid", "security_findings", ["uuid"], unique=True)
    op.create_index(
        "ix_security_findings_organization_id",
        "security_findings",
        ["organization_id"],
        unique=False,
    )
    op.create_index(
        "ix_security_findings_scan_run_id",
        "security_findings",
        ["scan_run_id"],
        unique=False,
    )
    op.create_index(
        "ix_security_findings_vulnerability_id",
        "security_findings",
        ["vulnerability_id"],
        unique=False,
    )

    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in (
            "integrations",
            "repositories",
            "scan_runs",
            "vulnerabilities",
            "security_findings",
        ):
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
        for table in (
            "security_findings",
            "vulnerabilities",
            "scan_runs",
            "repositories",
            "integrations",
        ):
            op.execute(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON {table};")
            op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")

    op.drop_table("security_findings")
    op.drop_table("vulnerabilities")
    op.drop_table("scan_runs")
    op.drop_table("webhook_deliveries")
    op.drop_table("repositories")
    op.drop_table("integrations")

    if bind.dialect.name == "postgresql":
        for enum_name in (
            "vulnerabilitystatus",
            "vulnerabilityseverity",
            "vulnerabilitycategory",
            "integrationstatus",
            "integrationprovider",
        ):
            op.execute(f"DROP TYPE IF EXISTS {enum_name};")
