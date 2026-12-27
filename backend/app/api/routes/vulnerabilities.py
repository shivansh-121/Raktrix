"""Normalized tenant vulnerability management routes."""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_org_membership, require_org_roles
from app.core.config import settings
from app.database.session import get_db
from app.models.asset import Asset
from app.models.membership import Membership, MembershipRole
from app.models.repository import Repository
from app.models.vulnerability import (
    Vulnerability,
    VulnerabilityCategory,
    VulnerabilitySeverity,
    VulnerabilityStatus,
)
from app.schemas.github import (
    VulnerabilityAnalysisResponse,
    VulnerabilityResponse,
    VulnerabilityStatusUpdate,
)
from app.services.audit import record_audit_event

router = APIRouter(prefix="/organizations/{org_id}/vulnerabilities", tags=["vulnerabilities"])


def _to_vuln_response(vuln: Vulnerability, db: Session) -> VulnerabilityResponse:
    repo_uuid: uuid.UUID | None = None
    asset_uuid: uuid.UUID | None = None
    if vuln.repository_id is not None:
        repo = db.get(Repository, vuln.repository_id)
        if repo is not None:
            repo_uuid = repo.uuid
    if vuln.asset_id is not None:
        asset = db.get(Asset, vuln.asset_id)
        if asset is not None:
            asset_uuid = asset.uuid
    return VulnerabilityResponse(
        id=vuln.uuid,
        repository_id=repo_uuid,
        asset_id=asset_uuid,
        title=vuln.title,
        description=vuln.description,
        category=vuln.category,
        severity=vuln.severity,
        status=vuln.status,
        scanner_source=vuln.scanner_source,
        rule_id=vuln.rule_id,
        cve_id=vuln.cve_id,
        file_path=vuln.file_path,
        line_number=vuln.line_number,
        code_snippet_redacted=vuln.code_snippet_redacted,
        remediation_guidance=vuln.remediation_guidance,
        first_detected_at=vuln.first_detected_at,
        last_detected_at=vuln.last_detected_at,
        resolved_at=vuln.resolved_at,
    )


@router.get("", response_model=list[VulnerabilityResponse])
def list_vulnerabilities(
    severity: VulnerabilitySeverity | None = None,
    category: VulnerabilityCategory | None = None,
    vuln_status: VulnerabilityStatus | None = Query(default=None, alias="status"),
    scanner_source: str | None = Query(default=None, max_length=60),
    search: str | None = Query(default=None, max_length=120),
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> list[VulnerabilityResponse]:
    """List normalized vulnerabilities for the active organization."""
    stmt = select(Vulnerability).where(
        Vulnerability.organization_id == membership.organization_id
    )
    if severity is not None:
        stmt = stmt.where(Vulnerability.severity == severity)
    if category is not None:
        stmt = stmt.where(Vulnerability.category == category)
    if vuln_status is not None:
        stmt = stmt.where(Vulnerability.status == vuln_status)
    if scanner_source:
        stmt = stmt.where(Vulnerability.scanner_source == scanner_source.strip().lower())
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                Vulnerability.title.ilike(pattern),
                Vulnerability.file_path.ilike(pattern),
                Vulnerability.rule_id.ilike(pattern),
                Vulnerability.cve_id.ilike(pattern),
            )
        )
    rows = db.scalars(stmt.order_by(Vulnerability.last_detected_at.desc())).all()
    return [_to_vuln_response(row, db) for row in rows]


@router.patch("/{vuln_id}", response_model=VulnerabilityResponse)
def update_vulnerability_status(
    vuln_id: uuid.UUID,
    payload: VulnerabilityStatusUpdate,
    request: Request,
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.DEVELOPER,
            MembershipRole.SECURITY_ANALYST,
        )
    ),
    db: Session = Depends(get_db),
) -> VulnerabilityResponse:
    """Update a vulnerability's remediation workflow status."""
    vuln = db.scalar(
        select(Vulnerability).where(
            Vulnerability.organization_id == membership.organization_id,
            Vulnerability.uuid == vuln_id,
        )
    )
    if vuln is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found",
        )

    previous = vuln.status.value
    vuln.status = payload.status
    vuln.resolved_at = (
        datetime.now(timezone.utc) if payload.status == VulnerabilityStatus.RESOLVED else None
    )
    record_audit_event(
        db,
        action="vulnerability.status_updated",
        resource_type="vulnerability",
        resource_id=str(vuln.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"previous_status": previous, "new_status": payload.status.value},
    )
    db.commit()
    db.refresh(vuln)
    return _to_vuln_response(vuln, db)


@router.post("/{vuln_id}/analyze", response_model=VulnerabilityAnalysisResponse)
def analyze_vulnerability(
    vuln_id: uuid.UUID,
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> VulnerabilityAnalysisResponse:
    """Return deterministic impact and remediation guidance (untrusted-code safe)."""
    vuln = db.scalar(
        select(Vulnerability).where(
            Vulnerability.organization_id == membership.organization_id,
            Vulnerability.uuid == vuln_id,
        )
    )
    if vuln is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found",
        )

    impact_map = {
        VulnerabilityCategory.SECRET_EXPOSURE: (
            "Exposed credentials can enable unauthorized access to external APIs, source "
            "repositories, or production data stores."
        ),
        VulnerabilityCategory.SAST: (
            "Unsafe code patterns may allow injection, arbitrary execution, or privilege bypass "
            "when reachable from untrusted input."
        ),
        VulnerabilityCategory.DEPENDENCY_CVE: (
            "Known vulnerabilities in third-party dependencies expose the application to "
            "documented exploits if vulnerable code paths are invoked."
        ),
        VulnerabilityCategory.IAC_MISCONFIGURATION: (
            "Insecure container or infrastructure defaults can weaken isolation boundaries or "
            "expose internal services."
        ),
    }

    return VulnerabilityAnalysisResponse(
        vulnerability_id=vuln.uuid,
        detection_classification="confirmed_scanner_finding",
        summary=(
            f"{vuln.scanner_source} flagged '{vuln.title}' in "
            f"{vuln.file_path or 'target artifact'}"
            f"{f' (line {vuln.line_number})' if vuln.line_number else ''}."
        ),
        potential_impact=impact_map[vuln.category],
        secure_pattern_recommendation=(
            vuln.remediation_guidance
            or "Apply parameterized APIs, rotate exposed secrets, and enforce least privilege."
        ),
        requires_developer_approval=True,
        ai_provider_status=(
            "configured" if settings.AI_PROVIDER != "none" else "deterministic_only_phase_5_pending"
        ),
    )
