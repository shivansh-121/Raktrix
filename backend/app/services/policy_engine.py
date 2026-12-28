"""Deterministic security policy evaluation engine decoupled from AI inference."""

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.governance import (
    Notification,
    PolicyEnforcementMode,
    PolicyType,
    SecurityPolicy,
)
from app.models.repository import Repository
from app.models.security_telemetry import (
    InvestigationStatus,
    SecurityEvent,
    SecurityEventDomain,
)
from app.models.vulnerability import (
    Vulnerability,
    VulnerabilityCategory,
    VulnerabilitySeverity,
    VulnerabilityStatus,
)
from app.services.policy_integrity import policy_integrity_matches

DEFAULT_POLICIES: list[dict[str, Any]] = [
    {
        "name": "Block Pull Requests Containing Verified Secrets",
        "policy_type": PolicyType.PR_SECRET_BLOCK,
        "enforcement_mode": PolicyEnforcementMode.BLOCK,
        "config_json": {"max_open_secrets": 0},
    },
    {
        "name": "Alert on Critical Dependency & Code Vulnerabilities",
        "policy_type": PolicyType.CRITICAL_VULN_ALERT,
        "enforcement_mode": PolicyEnforcementMode.ALERT,
        "config_json": {"max_critical_vulns": 0},
    },
    {
        "name": "Alert on Abnormal Database Activity",
        "policy_type": PolicyType.DB_ANOMALY_ALERT,
        "enforcement_mode": PolicyEnforcementMode.ALERT,
        "config_json": {"max_open_db_events": 0},
    },
    {
        "name": "Require Human Approval for Remediation Actions",
        "policy_type": PolicyType.REQUIRE_REMEDIATION_APPROVAL,
        "enforcement_mode": PolicyEnforcementMode.REQUIRE_APPROVAL,
        "config_json": {"require_developer_signoff": True},
    },
]


def _config_int(config: Any, key: str, default: int) -> int:
    """Parse an integer policy threshold without letting malformed config crash evaluation."""
    if not isinstance(config, dict):
        return default
    raw = config.get(key, default)
    if raw is None or isinstance(raw, bool):
        return default
    try:
        return int(raw)
    except (TypeError, ValueError, OverflowError):
        return default


def seed_default_policies(db: Session, organization_id: int) -> list[SecurityPolicy]:
    """Create baseline deterministic policies when none exist yet."""
    existing = db.scalars(
        select(SecurityPolicy).where(SecurityPolicy.organization_id == organization_id)
    ).all()
    if existing:
        return list(existing)

    created: list[SecurityPolicy] = []
    for item in DEFAULT_POLICIES:
        policy = SecurityPolicy(
            organization_id=organization_id,
            name=item["name"],
            policy_type=item["policy_type"],
            enabled=True,
            enforcement_mode=item["enforcement_mode"],
            config_json=item["config_json"],
        )
        from app.services.policy_integrity import policy_integrity_hash

        policy.integrity_hash = policy_integrity_hash(
            name=policy.name,
            policy_type=policy.policy_type.value,
            enabled=policy.enabled,
            enforcement_mode=policy.enforcement_mode.value,
            config_json=policy.config_json,
        )
        db.add(policy)
        created.append(policy)
    db.flush()
    return created


def evaluate_policies(db: Session, organization_id: int) -> list[dict[str, Any]]:
    """Evaluate all enabled deterministic policies against live tenant state."""
    policies = db.scalars(
        select(SecurityPolicy).where(
            SecurityPolicy.organization_id == organization_id,
            SecurityPolicy.enabled.is_(True),
        )
    ).all()

    open_secrets = db.scalar(
        select(func.count(Vulnerability.id)).where(
            Vulnerability.organization_id == organization_id,
            Vulnerability.category == VulnerabilityCategory.SECRET_EXPOSURE,
            Vulnerability.status.in_([VulnerabilityStatus.OPEN, VulnerabilityStatus.IN_REVIEW]),
        )
    ) or 0
    open_critical = db.scalar(
        select(func.count(Vulnerability.id)).where(
            Vulnerability.organization_id == organization_id,
            Vulnerability.severity == VulnerabilitySeverity.CRITICAL,
            Vulnerability.status.in_([VulnerabilityStatus.OPEN, VulnerabilityStatus.IN_REVIEW]),
        )
    ) or 0
    open_high = db.scalar(
        select(func.count(Vulnerability.id)).where(
            Vulnerability.organization_id == organization_id,
            Vulnerability.severity == VulnerabilitySeverity.HIGH,
            Vulnerability.status.in_([VulnerabilityStatus.OPEN, VulnerabilityStatus.IN_REVIEW]),
        )
    ) or 0
    repos = db.scalars(
        select(Repository).where(Repository.organization_id == organization_id)
    ).all()
    open_db_events = db.scalar(
        select(func.count(SecurityEvent.id)).where(
            SecurityEvent.organization_id == organization_id,
            SecurityEvent.source_domain == SecurityEventDomain.DATABASE,
            SecurityEvent.investigation_status.in_(
                [InvestigationStatus.OPEN, InvestigationStatus.INVESTIGATING]
            ),
        )
    ) or 0

    results: list[dict[str, Any]] = []
    for policy in policies:
        if not policy_integrity_matches(policy):
            results.append(
                {
                    "policy_id": str(policy.uuid),
                    "name": policy.name,
                    "policy_type": policy.policy_type.value,
                    "enforcement_mode": policy.enforcement_mode.value,
                    "status": "tampered",
                    "reason": "Policy integrity check failed. Rule execution was blocked.",
                }
            )
            continue
        violated = False
        reason = "Compliant"
        severity = "low"

        if policy.policy_type == PolicyType.PR_SECRET_BLOCK:
            threshold = _config_int(policy.config_json, "max_open_secrets", 0)
            if open_secrets > threshold:
                violated = True
                severity = "critical"
                reason = f"{open_secrets} open secret exposure(s) violate threshold ({threshold}); PR merge blocked."
        elif policy.policy_type == PolicyType.CRITICAL_VULN_ALERT:
            threshold = _config_int(policy.config_json, "max_critical_vulns", 0)
            if open_critical > threshold:
                violated = True
                severity = "critical"
                reason = f"{open_critical} open critical vulnerability(s) exceed threshold ({threshold})."
        elif policy.policy_type == PolicyType.DB_ANOMALY_ALERT:
            threshold = _config_int(policy.config_json, "max_open_db_events", 0)
            if open_db_events > threshold:
                violated = True
                severity = "high"
                reason = f"{open_db_events} open database security alert(s) exceed threshold ({threshold})."
        elif policy.policy_type == PolicyType.REQUIRE_REMEDIATION_APPROVAL:
            reason = "Enforced: developer/analyst approval required on all remediation actions."
        elif policy.policy_type == PolicyType.PR_REQUIRE_CHECKS:
            unchecked = [
                r.full_name
                for r in repos
                if not (r.scan_policy_json or {}).get("scan_on_pr", True)
            ]
            if unchecked:
                violated = True
                severity = "high"
                reason = f"Repositories missing PR check enforcement: {', '.join(unchecked[:5])}."
            else:
                reason = f"All {len(repos)} connected repository(ies) require PR checks."
        elif policy.policy_type == PolicyType.RESTRICT_FINDINGS_ACCESS:
            reason = "Enforced: cross-tenant isolation and RBAC findings access controls active."
        elif policy.policy_type == PolicyType.ALERT_THRESHOLD:
            threshold = _config_int(policy.config_json, "max_high_and_critical", 5)
            combined = open_critical + open_high
            if combined > threshold:
                violated = True
                severity = "high"
                reason = f"{combined} combined open critical/high finding(s) exceed threshold ({threshold})."
            else:
                reason = f"{combined} combined open critical/high finding(s) within threshold ({threshold})."

        if violated:
            existing_unread = db.scalar(
                select(Notification).where(
                    Notification.organization_id == organization_id,
                    Notification.source_type == "policy_evaluation",
                    Notification.source_id == str(policy.uuid),
                    Notification.is_read.is_(False),
                )
            )
            if existing_unread is None:
                db.add(
                    Notification(
                        organization_id=organization_id,
                        severity=severity,
                        title=f"Policy Triggered: {policy.name}",
                        message=reason,
                        source_type="policy_evaluation",
                        source_id=str(policy.uuid),
                    )
                )

        results.append(
            {
                "policy_id": str(policy.uuid),
                "name": policy.name,
                "policy_type": policy.policy_type.value,
                "enforcement_mode": policy.enforcement_mode.value,
                "status": "violated" if violated else "compliant",
                "reason": reason,
            }
        )
    return results
