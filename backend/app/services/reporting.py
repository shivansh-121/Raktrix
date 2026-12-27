"""Security & compliance report generator backed strictly by live database metrics."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.audit_log import AuditLog
from app.models.incident import Incident, IncidentStatus
from app.models.organization import Organization
from app.models.security_telemetry import SecurityEvent
from app.models.vulnerability import ScanRun, Vulnerability, VulnerabilityStatus
from app.services.policy_engine import evaluate_policies


def generate_organization_report(db: Session, org: Organization) -> dict[str, Any]:
    """Compile an executive security posture report from live database records."""
    now = datetime.now(timezone.utc)
    total_assets = db.scalar(
        select(func.count(Asset.id)).where(Asset.organization_id == org.id)
    ) or 0
    total_scans = db.scalar(
        select(func.count(ScanRun.id)).where(ScanRun.organization_id == org.id)
    ) or 0

    open_vulns = db.scalars(
        select(Vulnerability).where(
            Vulnerability.organization_id == org.id,
            Vulnerability.status.in_([VulnerabilityStatus.OPEN, VulnerabilityStatus.IN_REVIEW]),
        )
    ).all()
    vuln_by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in open_vulns:
        vuln_by_sev[v.severity.value] += 1

    active_incidents = db.scalar(
        select(func.count(Incident.id)).where(
            Incident.organization_id == org.id,
            Incident.status.in_([IncidentStatus.ACTIVE, IncidentStatus.INVESTIGATING]),
        )
    ) or 0
    resolved_incidents = db.scalar(
        select(func.count(Incident.id)).where(
            Incident.organization_id == org.id,
            Incident.status == IncidentStatus.RESOLVED,
        )
    ) or 0
    security_events_total = db.scalar(
        select(func.count(SecurityEvent.id)).where(SecurityEvent.organization_id == org.id)
    ) or 0
    audit_events_total = db.scalar(
        select(func.count(AuditLog.id)).where(AuditLog.organization_id == org.id)
    ) or 0

    policy_results = evaluate_policies(db, org.id)

    return {
        "organization_id": str(org.uuid),
        "organization_name": org.name,
        "generated_at": now.isoformat(),
        "total_assets": total_assets,
        "total_scan_runs": total_scans,
        "open_vulnerabilities_total": len(open_vulns),
        "open_vulnerabilities_by_severity": vuln_by_sev,
        "active_incidents": active_incidents,
        "resolved_incidents": resolved_incidents,
        "security_events_total": security_events_total,
        "audit_events_total": audit_events_total,
        "policy_evaluations": policy_results,
    }


def render_report_markdown(report: dict[str, Any]) -> str:
    """Format a report payload as clean Markdown for export."""
    sev = report["open_vulnerabilities_by_severity"]
    lines = [
        f"# Raktrix Security Posture Report — {report['organization_name']}",
        "",
        f"- **Generated (UTC)**: `{report['generated_at']}`",
        f"- **Organization UUID**: `{report['organization_id']}`",
        f"- **Monitored Assets**: {report['total_assets']}",
        f"- **Executed Scans**: {report['total_scan_runs']}",
        f"- **Open Vulnerabilities**: {report['open_vulnerabilities_total']} "
        f"(Critical: {sev['critical']}, High: {sev['high']}, Medium: {sev['medium']}, Low: {sev['low']})",
        f"- **Active / Resolved Incidents**: {report['active_incidents']} / {report['resolved_incidents']}",
        f"- **Runtime Security Events**: {report['security_events_total']}",
        f"- **Audit Trail Entries**: {report['audit_events_total']}",
        "",
        "## Deterministic Policy Evaluations",
        "",
    ]
    if not report["policy_evaluations"]:
        lines.append("- No active policies configured.")
    else:
        for item in report["policy_evaluations"]:
            lines.append(
                f"- **{item['name']}** (`{item['enforcement_mode']}`): "
                f"**{item['status'].upper()}** — {item['reason']}"
            )
    return "\n".join(lines) + "\n"
