"""GitHub App integration, repository scanning, and webhook routes."""

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_org_membership, require_org_roles
from app.core.config import settings
from app.database.session import get_db
from app.models.asset import Asset, AssetCriticality, AssetEnvironment, AssetStatus, AssetType
from app.models.integration import Integration, IntegrationProvider, IntegrationStatus
from app.models.membership import Membership, MembershipRole
from app.models.repository import Repository, WebhookDelivery
from app.models.vulnerability import ScanRun
from app.scanners.runner import get_scanner_availability
from app.schemas.github import (
    GitHubAppInstallRequest,
    GitHubStatusResponse,
    IntegrationResponse,
    RepositoryCreate,
    RepositoryResponse,
    RepositoryUpdate,
    ScanRunResponse,
    ScanTriggerRequest,
    WebhookDeliveryResponse,
)
from app.services.audit import record_audit_event
from app.services.github_service import (
    github_app_configured,
    resolve_or_checkout_repository,
    run_and_persist_repository_scan,
    validate_local_repository_path,
    verify_github_webhook_signature,
)

router = APIRouter(tags=["github"])

_LEAST_PRIVILEGE_GITHUB_PERMISSIONS = {
    "contents": "read",
    "metadata": "read",
    "pull_requests": "read",
    "checks": "write",
    "vulnerability_alerts": "read",
}


def _to_integration_response(item: Integration) -> IntegrationResponse:
    return IntegrationResponse(
        id=item.uuid,
        provider=item.provider,
        name=item.name,
        account_login=item.account_login,
        external_installation_id=item.external_installation_id,
        status=item.status,
        permissions_json=item.permissions_json,
        last_verified_at=item.last_verified_at,
        created_at=item.created_at,
    )


def _to_repo_response(repo: Repository, db: Session) -> RepositoryResponse:
    asset_uuid: uuid.UUID | None = None
    if repo.asset_id is not None:
        asset = db.get(Asset, repo.asset_id)
        if asset is not None:
            asset_uuid = asset.uuid
    return RepositoryResponse(
        id=repo.uuid,
        asset_id=asset_uuid,
        full_name=repo.full_name,
        default_branch=repo.default_branch,
        local_path=repo.local_path,
        is_private=repo.is_private,
        scan_policy_json=repo.scan_policy_json,
        last_scanned_at=repo.last_scanned_at,
        last_scan_status=repo.last_scan_status,
        created_at=repo.created_at,
    )


def _to_scan_response(run: ScanRun, repo: Repository) -> ScanRunResponse:
    return ScanRunResponse(
        id=run.uuid,
        repository_id=repo.uuid,
        repository_name=repo.full_name,
        trigger_type=run.trigger_type,
        pr_number=run.pr_number,
        commit_sha=run.commit_sha,
        branch=run.branch,
        status=run.status,
        scanners_executed_json=run.scanners_executed_json,
        findings_count=run.findings_count,
        summary_json=run.summary_json,
        pr_check_status=run.pr_check_status,
        started_at=run.started_at,
        completed_at=run.completed_at,
    )


@router.get("/organizations/{org_id}/github/status", response_model=GitHubStatusResponse)
def get_github_status(
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> GitHubStatusResponse:
    """Return honest GitHub App readiness, webhook secret state, and scanner availability."""
    integration = db.scalar(
        select(Integration).where(
            Integration.organization_id == membership.organization_id,
            Integration.provider == IntegrationProvider.GITHUB_APP,
        )
    )
    return GitHubStatusResponse(
        github_app_configured=github_app_configured(),
        webhook_secret_configured=bool(settings.GITHUB_WEBHOOK_SECRET.strip()),
        integration=_to_integration_response(integration) if integration else None,
        scanners=get_scanner_availability(),
    )


@router.post(
    "/organizations/{org_id}/github/integrations",
    response_model=IntegrationResponse,
    status_code=status.HTTP_201_CREATED,
)
def configure_github_app_installation(
    payload: GitHubAppInstallRequest,
    request: Request,
    membership: Membership = Depends(require_org_roles(MembershipRole.OWNER, MembershipRole.ADMIN)),
    db: Session = Depends(get_db),
) -> IntegrationResponse:
    """Register a least-privilege GitHub App installation for this organization."""
    integration = db.scalar(
        select(Integration).where(
            Integration.organization_id == membership.organization_id,
            Integration.provider == IntegrationProvider.GITHUB_APP,
        )
    )
    app_ready = github_app_configured() and bool(payload.external_installation_id)
    new_status = (
        IntegrationStatus.CONNECTED
        if app_ready
        else IntegrationStatus.AWAITING_CONFIGURATION
    )

    if integration is None:
        integration = Integration(
            organization_id=membership.organization_id,
            provider=IntegrationProvider.GITHUB_APP,
            name=f"GitHub App ({payload.account_login.strip()})",
            account_login=payload.account_login.strip(),
            external_installation_id=payload.external_installation_id,
            status=new_status,
            permissions_json=_LEAST_PRIVILEGE_GITHUB_PERMISSIONS,
            last_verified_at=datetime.now(timezone.utc) if app_ready else None,
        )
        db.add(integration)
    else:
        integration.name = f"GitHub App ({payload.account_login.strip()})"
        integration.account_login = payload.account_login.strip()
        integration.external_installation_id = payload.external_installation_id
        integration.status = new_status
        integration.permissions_json = _LEAST_PRIVILEGE_GITHUB_PERMISSIONS
        integration.last_verified_at = datetime.now(timezone.utc) if app_ready else None

    db.flush()
    record_audit_event(
        db,
        action="github.integration.updated",
        resource_type="integration",
        resource_id=str(integration.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={
            "account_login": integration.account_login,
            "status": integration.status.value,
        },
    )
    db.commit()
    db.refresh(integration)
    return _to_integration_response(integration)


@router.get("/organizations/{org_id}/github/repositories", response_model=list[RepositoryResponse])
def list_repositories(
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> list[RepositoryResponse]:
    """List repositories connected to the active organization."""
    repos = db.scalars(
        select(Repository)
        .where(Repository.organization_id == membership.organization_id)
        .order_by(Repository.created_at.desc())
    ).all()
    return [_to_repo_response(repo, db) for repo in repos]


@router.post(
    "/organizations/{org_id}/github/repositories",
    response_model=RepositoryResponse,
    status_code=status.HTTP_201_CREATED,
)
def connect_repository(
    payload: RepositoryCreate,
    request: Request,
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.DEVELOPER,
        )
    ),
    db: Session = Depends(get_db),
) -> RepositoryResponse:
    """Connect a GitHub repository and synchronize its Asset registry record."""
    normalized_name = payload.full_name.strip()
    existing = db.scalar(
        select(Repository).where(
            Repository.organization_id == membership.organization_id,
            Repository.full_name == normalized_name,
        )
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Repository is already connected to this organization",
        )

    integration = db.scalar(
        select(Integration).where(
            Integration.organization_id == membership.organization_id,
            Integration.provider == IntegrationProvider.GITHUB_APP,
        )
    )

    normalized_local_path = None
    if payload.local_path:
        try:
            normalized_local_path = validate_local_repository_path(payload.local_path)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

    asset = Asset(
        organization_id=membership.organization_id,
        name=normalized_name,
        asset_type=AssetType.REPOSITORY,
        environment=AssetEnvironment.PRODUCTION,
        criticality=AssetCriticality.HIGH,
        status=AssetStatus.ACTIVE if normalized_local_path else AssetStatus.PENDING_CONNECTION,
        identifier=f"github.com/{normalized_name}",
        description="Connected GitHub repository monitored by Raktrix AppSec scanners.",
        created_by_user_id=membership.user_id,
    )
    db.add(asset)
    db.flush()

    repo = Repository(
        organization_id=membership.organization_id,
        asset_id=asset.id,
        integration_id=integration.id if integration else None,
        full_name=normalized_name,
        default_branch=payload.default_branch.strip(),
        local_path=normalized_local_path,
        is_private=payload.is_private,
        scan_policy_json=payload.scan_policy_json.model_dump(),
    )
    resolve_or_checkout_repository(db, repo, allow_clone=False)
    db.add(repo)
    db.flush()

    record_audit_event(
        db,
        action="github.repository.connected",
        resource_type="repository",
        resource_id=str(repo.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"full_name": repo.full_name},
    )
    db.commit()
    db.refresh(repo)
    return _to_repo_response(repo, db)


@router.patch("/organizations/{org_id}/github/repositories/{repo_id}", response_model=RepositoryResponse)
def update_repository(
    repo_id: uuid.UUID,
    payload: RepositoryUpdate,
    request: Request,
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.DEVELOPER,
        )
    ),
    db: Session = Depends(get_db),
) -> RepositoryResponse:
    """Update repository scan policy or local checkout path."""
    repo = db.scalar(
        select(Repository).where(
            Repository.organization_id == membership.organization_id,
            Repository.uuid == repo_id,
        )
    )
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found")

    if payload.default_branch is not None:
        repo.default_branch = payload.default_branch.strip()
    if payload.local_path is not None:
        if payload.local_path.strip():
            try:
                repo.local_path = validate_local_repository_path(payload.local_path)
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=str(exc),
                ) from exc
        else:
            repo.local_path = None
    if payload.scan_policy_json is not None:
        repo.scan_policy_json = payload.scan_policy_json.model_dump()

    record_audit_event(
        db,
        action="github.repository.updated",
        resource_type="repository",
        resource_id=str(repo.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"full_name": repo.full_name},
    )
    db.commit()
    db.refresh(repo)
    return _to_repo_response(repo, db)


@router.delete("/organizations/{org_id}/github/repositories/{repo_id}", status_code=status.HTTP_204_NO_CONTENT)
def disconnect_repository(
    repo_id: uuid.UUID,
    request: Request,
    membership: Membership = Depends(require_org_roles(MembershipRole.OWNER, MembershipRole.ADMIN)),
    db: Session = Depends(get_db),
) -> Response:
    """Disconnect a repository from monitoring."""
    repo = db.scalar(
        select(Repository).where(
            Repository.organization_id == membership.organization_id,
            Repository.uuid == repo_id,
        )
    )
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found")

    record_audit_event(
        db,
        action="github.repository.disconnected",
        resource_type="repository",
        resource_id=str(repo.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={"full_name": repo.full_name},
    )
    db.delete(repo)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/organizations/{org_id}/github/repositories/{repo_id}/scan",
    response_model=ScanRunResponse,
    status_code=status.HTTP_201_CREATED,
)
def trigger_repository_scan(
    repo_id: uuid.UUID,
    request: Request,
    payload: ScanTriggerRequest | None = None,
    membership: Membership = Depends(
        require_org_roles(
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.DEVELOPER,
            MembershipRole.SECURITY_ANALYST,
        )
    ),
    db: Session = Depends(get_db),
) -> ScanRunResponse:
    """Execute configured security scanners on a repository and record normalized findings."""
    repo = db.scalar(
        select(Repository).where(
            Repository.organization_id == membership.organization_id,
            Repository.uuid == repo_id,
        )
    )
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found")

    pr_number = payload.pr_number if payload else None
    trigger_type = "pull_request" if pr_number is not None else "manual"
    scan_run = run_and_persist_repository_scan(
        db,
        repo,
        trigger_type=trigger_type,
        pr_number=pr_number,
        commit_sha=payload.commit_sha if payload else None,
        branch=payload.branch if payload else None,
    )
    record_audit_event(
        db,
        action="github.scan.executed",
        resource_type="scan_run",
        resource_id=str(scan_run.uuid),
        organization_id=membership.organization_id,
        actor_user=membership.user,
        request=request,
        details={
            "repository": repo.full_name,
            "status": scan_run.status,
            "findings_count": scan_run.findings_count,
        },
    )
    db.commit()
    db.refresh(scan_run)
    return _to_scan_response(scan_run, repo)


@router.get("/organizations/{org_id}/github/scans", response_model=list[ScanRunResponse])
def list_scan_runs(
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> list[ScanRunResponse]:
    """List recent repository and PR scan runs."""
    runs = db.scalars(
        select(ScanRun)
        .where(ScanRun.organization_id == membership.organization_id)
        .order_by(ScanRun.started_at.desc())
        .limit(50)
    ).all()
    repos_by_id = {
        r.id: r
        for r in db.scalars(
            select(Repository).where(Repository.organization_id == membership.organization_id)
        ).all()
    }
    results: list[ScanRunResponse] = []
    for run in runs:
        repo = repos_by_id.get(run.repository_id)
        if repo is not None:
            results.append(_to_scan_response(run, repo))
    return results


@router.get("/organizations/{org_id}/github/webhooks", response_model=list[WebhookDeliveryResponse])
def list_webhook_deliveries(
    membership: Membership = Depends(get_org_membership),
    db: Session = Depends(get_db),
) -> list[WebhookDeliveryResponse]:
    """List deduplicated GitHub webhook deliveries for this organization."""
    rows = db.scalars(
        select(WebhookDelivery)
        .where(WebhookDelivery.organization_id == membership.organization_id)
        .order_by(WebhookDelivery.received_at.desc())
        .limit(50)
    ).all()
    return [
        WebhookDeliveryResponse(
            id=row.uuid,
            delivery_id=row.delivery_id,
            event_type=row.event_type,
            repository_full_name=row.repository_full_name,
            signature_valid=row.signature_valid,
            status=row.status,
            payload_summary_json=row.payload_summary_json,
            received_at=row.received_at,
        )
        for row in rows
    ]


@router.post("/github/webhooks")
async def receive_github_webhook(
    request: Request,
    x_github_event: str = Header(..., alias="X-GitHub-Event"),
    x_github_delivery: str = Header(..., alias="X-GitHub-Delivery"),
    x_hub_signature_256: str | None = Header(default=None, alias="X-Hub-Signature-256"),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Verify, deduplicate, and process GitHub webhook events."""
    secret = settings.GITHUB_WEBHOOK_SECRET.strip()
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub webhook secret is not configured on this control plane",
        )

    raw_body = await request.body()
    if not verify_github_webhook_signature(secret, raw_body, x_hub_signature_256):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid GitHub webhook signature",
        )

    existing_delivery = db.scalar(
        select(WebhookDelivery).where(WebhookDelivery.delivery_id == x_github_delivery)
    )
    if existing_delivery is not None:
        return {
            "status": "duplicate_ignored",
            "delivery_id": x_github_delivery,
        }

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON webhook payload",
        ) from exc

    repo_full_name = (payload.get("repository") or {}).get("full_name")
    repo = (
        db.scalar(select(Repository).where(Repository.full_name == repo_full_name))
        if repo_full_name
        else None
    )
    org_id = repo.organization_id if repo is not None else None

    delivery_status = "processed"
    summary: dict[str, Any] = {
        "action": payload.get("action"),
        "ref": payload.get("ref"),
        "sender": (payload.get("sender") or {}).get("login"),
    }

    if repo is not None and x_github_event == "pull_request":
        action = payload.get("action")
        if action in ("opened", "synchronize", "reopened") and (repo.scan_policy_json or {}).get(
            "scan_on_pr", True
        ):
            pr = payload.get("pull_request") or {}
            head = pr.get("head") or {}
            scan_run = run_and_persist_repository_scan(
                db,
                repo,
                trigger_type="pull_request",
                pr_number=payload.get("number") or pr.get("number"),
                commit_sha=head.get("sha"),
                branch=head.get("ref"),
            )
            summary["scan_run_id"] = str(scan_run.uuid)
            summary["scan_status"] = scan_run.status
            summary["findings_count"] = scan_run.findings_count

    elif repo is not None and x_github_event == "push":
        scan_run = run_and_persist_repository_scan(
            db,
            repo,
            trigger_type="push",
            commit_sha=payload.get("after"),
            branch=str(payload.get("ref") or "").replace("refs/heads/", "") or None,
        )
        summary["scan_run_id"] = str(scan_run.uuid)
        summary["scan_status"] = scan_run.status

    delivery = WebhookDelivery(
        organization_id=org_id,
        provider="github",
        delivery_id=x_github_delivery,
        event_type=x_github_event,
        repository_full_name=repo_full_name,
        signature_valid=True,
        status=delivery_status,
        payload_summary_json=summary,
    )
    db.add(delivery)
    if org_id is not None:
        record_audit_event(
            db,
            action="github.webhook.processed",
            resource_type="webhook_delivery",
            resource_id=x_github_delivery,
            organization_id=org_id,
            request=request,
            details={"event": x_github_event, "repository": repo_full_name},
        )
    db.commit()
    return {
        "status": delivery_status,
        "delivery_id": x_github_delivery,
        "event": x_github_event,
        "summary": summary,
    }
