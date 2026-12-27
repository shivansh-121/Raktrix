"""PostgreSQL read-only monitoring and deterministic database threat detection."""

import os
import re
from datetime import datetime, timezone
from typing import Any

from app.core.logging import redact_sensitive_data
from app.models.security_telemetry import (
    DatabaseConnection,
    DatabaseConnectionStatus,
    DatabaseEngine,
    EventSeverity,
    SecurityEvent,
    SecurityEventDomain,
)

_RAW_SECRET_PATTERNS = (
    re.compile(r"://[^/\s:@]+:[^/\s@]+@", re.IGNORECASE),
    re.compile(r"password\s*=", re.IGNORECASE),
    re.compile(r"pwd\s*=", re.IGNORECASE),
)

_SQLI_PATTERNS = (
    re.compile(r"(\bor\b|\band\b)\s+1\s*=\s*1", re.IGNORECASE),
    re.compile(r"\bunion\s+(all\s+)?select\b", re.IGNORECASE),
    re.compile(r";\s*(drop|alter|truncate|delete)\s+", re.IGNORECASE),
    re.compile(r"\bpg_sleep\s*\(", re.IGNORECASE),
    re.compile(r"'\s*--", re.IGNORECASE),
)

_PRIV_CHANGE_PATTERNS = (
    re.compile(r"\bgrant\s+.*\bto\b", re.IGNORECASE),
    re.compile(r"\balter\s+role\b.*\b(superuser|createdb|createrole|bypassrls)\b", re.IGNORECASE),
    re.compile(r"\bcreate\s+role\b.*\bsuperuser\b", re.IGNORECASE),
)

_SCHEMA_CHANGE_PATTERNS = (
    re.compile(r"\b(drop\s+table|drop\s+database|truncate\s+table|alter\s+table)\b", re.IGNORECASE),
)

_BULK_EXPORT_PATTERNS = (
    re.compile(r"\bcopy\s+.*\bto\b", re.IGNORECASE),
    re.compile(r"\bpg_dump\b", re.IGNORECASE),
)


def validate_credential_ref_safe(ref: str) -> str:
    """Reject raw passwords or embedded DSN credentials before persisting."""
    cleaned = ref.strip()
    for pattern in _RAW_SECRET_PATTERNS:
        if pattern.search(cleaned):
            raise ValueError(
                "credential_ref must reference a secrets manager or env variable "
                "(e.g. env:PG_READONLY_DSN or vault://db/prod), never a raw password"
            )
    if not (
        cleaned.startswith("env:")
        or cleaned.startswith("vault://")
        or cleaned.startswith("aws-sm://")
        or cleaned.startswith("gcp-sm://")
        or cleaned.startswith("agent-local://")
    ):
        raise ValueError(
            "credential_ref must begin with env:, vault://, aws-sm://, gcp-sm://, or agent-local://"
        )
    return cleaned


def probe_database_connection(conn: DatabaseConnection) -> dict[str, Any]:
    """Run strictly read-only catalog checks when an env: DSN is configured and reachable."""
    now = datetime.now(timezone.utc)
    conn.last_checked_at = now

    if conn.engine != DatabaseEngine.POSTGRESQL:
        conn.status = DatabaseConnectionStatus.AWAITING_CREDENTIALS
        summary = {
            "engine": conn.engine.value,
            "status": "planned_engine",
            "message": f"{conn.engine.value} telemetry adapter scheduled after PostgreSQL.",
        }
        conn.health_summary_json = summary
        return summary

    if not conn.credential_ref.startswith("env:"):
        conn.status = DatabaseConnectionStatus.AWAITING_CREDENTIALS
        summary = {
            "status": "customer_managed_secret",
            "monitoring_mode": conn.monitoring_mode,
            "message": (
                f"Credentials remain isolated at {conn.credential_ref}. "
                "Telemetry arrives via customer-side agent or explicit audit ingestion."
            ),
        }
        conn.health_summary_json = summary
        return summary

    env_var = conn.credential_ref.split("env:", 1)[1].strip()
    dsn = os.environ.get(env_var, "").strip()
    if not dsn:
        conn.status = DatabaseConnectionStatus.AWAITING_CREDENTIALS
        summary = {
            "status": "awaiting_credentials",
            "env_var": env_var,
            "message": f"Environment variable '{env_var}' is not set on this host.",
        }
        conn.health_summary_json = summary
        return summary

    try:
        import psycopg

        with psycopg.connect(dsn, connect_timeout=3) as pg_conn:
            with pg_conn.cursor() as cur:
                cur.execute("SELECT current_database(), version();")
                db_name, version = cur.fetchone()
                cur.execute("SELECT count(*) FROM pg_stat_activity;")
                active_sessions = int(cur.fetchone()[0])
                cur.execute("SELECT rolname FROM pg_roles WHERE rolsuper = true;")
                superusers = [row[0] for row in cur.fetchall()]

        conn.status = DatabaseConnectionStatus.ACTIVE
        summary = {
            "status": "connected",
            "database": db_name,
            "server_version": str(version)[:120],
            "active_sessions": active_sessions,
            "superuser_count": len(superusers),
            "read_only_probe": True,
        }
        conn.health_summary_json = summary
        return summary
    except Exception as exc:
        conn.status = DatabaseConnectionStatus.UNREACHABLE
        summary = {
            "status": "unreachable",
            "error": str(exc)[:200],
        }
        conn.health_summary_json = summary
        return summary


def evaluate_database_telemetry_event(
    *,
    organization_id: int,
    conn: DatabaseConnection,
    query_text: str | None,
    event_kind: str,
    db_user: str | None,
    client_ip: str | None,
    rows_returned: int,
    failed_attempts: int,
    sqlstate: str | None,
    occurred_at: datetime | None,
) -> list[SecurityEvent]:
    """Apply deterministic PostgreSQL security rules to an audit/query event."""
    events: list[SecurityEvent] = []
    timestamp = occurred_at or datetime.now(timezone.utc)
    normalized_query = (query_text or "").strip()
    redacted_query = normalized_query[:300] if normalized_query else None
    base_summary = redact_sensitive_data(
        {
            "database": conn.database_name,
            "host": conn.host,
            "event_kind": event_kind,
            "db_user": db_user,
            "rows_returned": rows_returned,
            "failed_attempts": failed_attempts,
            "sqlstate": sqlstate,
            "query_preview": redacted_query,
        }
    )

    if (
        event_kind == "auth_failure"
        or sqlstate in ("28P01", "28000")
        or failed_attempts >= 5
    ):
        severity = EventSeverity.HIGH if failed_attempts >= 5 else EventSeverity.MEDIUM
        events.append(
            SecurityEvent(
                organization_id=organization_id,
                asset_id=conn.asset_id,
                source_domain=SecurityEventDomain.DATABASE,
                event_type="db.auth.failed",
                severity=severity,
                detection_source="pg_audit_collector",
                title=(
                    f"Repeated database auth failures ({failed_attempts} attempts)"
                    if failed_attempts >= 5
                    else f"Database authentication failure on {conn.database_name}"
                ),
                description=(
                    f"Role '{db_user or 'unknown'}' failed authentication on "
                    f"PostgreSQL database '{conn.database_name}'."
                ),
                actor=db_user,
                source_ip=client_ip,
                raw_summary_redacted=base_summary,
                occurred_at=timestamp,
            )
        )

    if normalized_query and any(p.search(normalized_query) for p in _SQLI_PATTERNS):
        events.append(
            SecurityEvent(
                organization_id=organization_id,
                asset_id=conn.asset_id,
                source_domain=SecurityEventDomain.DATABASE,
                event_type="db.query.sqli_indicator",
                severity=EventSeverity.CRITICAL,
                detection_source="rule_based_detection",
                title=f"SQL injection pattern detected on {conn.database_name}",
                description=(
                    "Observed query containing deterministic SQL injection signature "
                    "(tautology, stacked DDL, UNION SELECT, or sleep probe)."
                ),
                actor=db_user,
                source_ip=client_ip,
                raw_summary_redacted=base_summary,
                occurred_at=timestamp,
            )
        )

    if normalized_query and any(p.search(normalized_query) for p in _PRIV_CHANGE_PATTERNS):
        events.append(
            SecurityEvent(
                organization_id=organization_id,
                asset_id=conn.asset_id,
                source_domain=SecurityEventDomain.DATABASE,
                event_type="db.privilege.escalation",
                severity=EventSeverity.HIGH,
                detection_source="pg_audit_collector",
                title=f"Database privilege change detected on {conn.database_name}",
                description=(
                    f"Privilege modification statement executed by '{db_user or 'unknown'}'."
                ),
                actor=db_user,
                source_ip=client_ip,
                raw_summary_redacted=base_summary,
                occurred_at=timestamp,
            )
        )

    if normalized_query and any(p.search(normalized_query) for p in _SCHEMA_CHANGE_PATTERNS):
        events.append(
            SecurityEvent(
                organization_id=organization_id,
                asset_id=conn.asset_id,
                source_domain=SecurityEventDomain.DATABASE,
                event_type="db.schema.ddl_change",
                severity=EventSeverity.HIGH,
                detection_source="pg_audit_collector",
                title=f"Destructive or schema-altering DDL on {conn.database_name}",
                description="Schema modification (DROP/ALTER/TRUNCATE) detected in audit stream.",
                actor=db_user,
                source_ip=client_ip,
                raw_summary_redacted=base_summary,
                occurred_at=timestamp,
            )
        )

    if (normalized_query and any(p.search(normalized_query) for p in _BULK_EXPORT_PATTERNS)) or (
        rows_returned >= 50000
    ):
        events.append(
            SecurityEvent(
                organization_id=organization_id,
                asset_id=conn.asset_id,
                source_domain=SecurityEventDomain.DATABASE,
                event_type="db.query.bulk_export",
                severity=EventSeverity.HIGH,
                detection_source="rule_based_detection",
                title=f"Potential bulk data exfiltration on {conn.database_name}",
                description=(
                    f"Query returned {rows_returned} rows or invoked COPY/pg_dump export."
                ),
                actor=db_user,
                source_ip=client_ip,
                raw_summary_redacted=base_summary,
                occurred_at=timestamp,
            )
        )

    return events
