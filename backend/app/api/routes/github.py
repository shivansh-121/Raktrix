"""GitHub App integration, repository scanning, and webhook routes."""

import json
import uuid
from sqlalchemy.exc import IntegrityError
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.api.dependencies import get_org_membership, require_org_roles
from app.core.config import settings
from app.database.session import (
    get_db,
    set_github_installation_context,
    set_tenant_context,
)
from app.models.asset import Asset, AssetCriticality, AssetEnvironment, AssetStatus, AssetType
from app.models.integration import Integration, IntegrationProvider, IntegrationStatus
from app.models.membership import Membership, MembershipRole
from app.models.organization import Organization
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





def _resolve_webhook_repositories(
    db: Session,
    repo_full_name: str | None,
    installation_id: str,
) -> list[Repository]:
    """Resolve repositories within the organization owning a GitHub installation."""

    if not repo_full_name or not installation_id:
        return []

    if db.bind is not None and db.bind.dialect.name == "postgresql":
        organization_id = db.scalar(
            text(
                """
                SELECT organization_id
                FROM github_installation_registry
                WHERE installation_id = :installation_id
                """
            ),
            {"installation_id": installation_id},
        )
    else:
        # SQLite is used by the automated test suite. Production
        # PostgreSQL uses the minimal installation registry above.
        integration = db.scalar(
            select(Integration).where(
                Integration.provider == IntegrationProvider.GITHUB_APP,
                Integration.external_installation_id == installation_id,
            )
        )
        organization_id = (
            integration.organization_id if integration is not None else None
        )

    if organization_id is None:
        return []

    organization_uuid = db.scalar(
        select(Organization.uuid).where(Organization.id == organization_id)
    )
    if organization_uuid is None:
        return []

    set_tenant_context(db, organization_uuid)

    return list(
        db.scalars(
            select(Repository).where(
                Repository.organization_id == organization_id,
                func.lower(Repository.full_name) == repo_full_name.lower(),
            )
        ).all()
    )



@router.get("/organizations/{org_id}/github/status")
def get_github_status(
    membership: Membership = Depends(get_org_membership),
) -> dict[str, Any]:
    """Return GitHub App configuration status for the active organization."""
    return {
        "github_app_configured": github_app_configured(),
    }

    return {
        "github_app_configured": github_app_configured(),
    }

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

    if db.bind is not None and db.bind.dialect.name == "postgresql":
        installation_id = (
            integration.external_installation_id.strip()
            if integration.external_installation_id
            else ""
        )

        db.execute(
            text("""
                DELETE FROM github_installation_registry
                WHERE organization_id = :organization_id
            """),
            {"organization_id": integration.organization_id},
        )

        if installation_id:
            db.execute(
                text("""
                    INSERT INTO github_installation_registry (
                        installation_id, organization_id
                    )
                    VALUES (:installation_id, :organization_id)
                    ON CONFLICT (installation_id) DO NOTHING
                """),
                {
                    "installation_id": installation_id,
                    "organization_id": integration.organization_id,
                },
            )

            registered_org_id = db.scalar(
                text("""
                    SELECT organization_id
                    FROM github_installation_registry
                    WHERE installation_id = :installation_id
                """),
                {"installation_id": installation_id},
            )

            if registered_org_id != integration.organization_id:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="This GitHub installation is already registered to another organization.",
                )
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
            func.lower(Repository.full_name) == normalized_name.lower(),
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

    asset_identifier = f"github.com/{normalized_name}"
    asset = db.scalar(
        select(Asset).where(
            Asset.organization_id == membership.organization_id,
            Asset.asset_type == AssetType.REPOSITORY,
            func.lower(Asset.identifier) == asset_identifier.lower(),
        )
    )
    asset_status = (
        AssetStatus.ACTIVE if normalized_local_path else AssetStatus.PENDING_CONNECTION
    )
    asset_description = "Connected GitHub repository monitored by Raktrix AppSec scanners."
    if asset is None:
        asset = Asset(
            organization_id=membership.organization_id,
            name=normalized_name,
            asset_type=AssetType.REPOSITORY,
            environment=AssetEnvironment.PRODUCTION,
            criticality=AssetCriticality.HIGH,
            status=asset_status,
            identifier=asset_identifier,
            description=asset_description,
            created_by_user_id=membership.user_id,
        )
        db.add(asset)
    else:
        asset.name = normalized_name
        asset.environment = AssetEnvironment.PRODUCTION
        asset.criticality = AssetCriticality.HIGH
        asset.status = asset_status
        asset.description = asset_description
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
    if repo.asset_id is not None:
        asset = db.get(Asset, repo.asset_id)
        if asset is not None:
            asset.status = AssetStatus.INACTIVE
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
    x_hub_signature_256: str | None = Header(
        default=None,
        alias="X-Hub-Signature-256",
    ),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Verify, tenant-scope, deduplicate, and process GitHub webhooks."""

    secret = settings.GITHUB_WEBHOOK_SECRET.strip()
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub webhook secret is not configured on this control plane",
        )

    if not x_github_delivery.strip() or len(x_github_delivery) > 128:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid GitHub delivery ID",
        )

    raw_body = await request.body()

    # Verify authenticity before trusting any payload fields.
    if not verify_github_webhook_signature(
        secret,
        raw_body,
        x_hub_signature_256,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid GitHub webhook signature",
        )

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON webhook payload",
        ) from exc

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON webhook payload",
        )

    installation_info = payload.get("installation")
    installation_info = (
        installation_info if isinstance(installation_info, dict) else {}
    )
    raw_installation_id = installation_info.get("id")

    if (
        not isinstance(raw_installation_id, (str, int))
        or isinstance(raw_installation_id, bool)
    ):
        return {
            "status": "ignored_unmatched_installation",
            "delivery_id": x_github_delivery,
        }

    installation_id = str(raw_installation_id).strip()
    if not installation_id or len(installation_id) > 120:
        return {
            "status": "ignored_unmatched_installation",
            "delivery_id": x_github_delivery,
        }

    # Resolve the installation before querying any tenant-owned table.
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        organization_id = db.scalar(
            text(
                """
                SELECT organization_id
                FROM github_installation_registry
                WHERE installation_id = :installation_id
                """
            ),
            {"installation_id": installation_id},
        )
    else:
        integration = db.scalar(
            select(Integration).where(
                Integration.provider == IntegrationProvider.GITHUB_APP,
                Integration.external_installation_id == installation_id,
            )
        )
        organization_id = (
            integration.organization_id if integration is not None else None
        )

    if organization_id is None:
        return {
            "status": "ignored_unmatched_installation",
            "delivery_id": x_github_delivery,
        }

    organization_uuid = db.scalar(
        select(Organization.uuid).where(
            Organization.id == organization_id,
        )
    )

    if organization_uuid is None:
        return {
            "status": "ignored_unmatched_installation",
            "delivery_id": x_github_delivery,
        }

    # Establish tenant RLS context before accessing delivery records.
    set_tenant_context(db, organization_uuid)

    existing_delivery = db.scalar(
        select(WebhookDelivery).where(
            WebhookDelivery.delivery_id == x_github_delivery,
        )
    )
    if existing_delivery is not None:
        return {
            "status": "duplicate_ignored",
            "delivery_id": x_github_delivery,
        }

    repository_info = payload.get("repository")
    repository_info = (
        repository_info if isinstance(repository_info, dict) else {}
    )
    raw_repo_full_name = repository_info.get("full_name")
    repo_full_name = (
        raw_repo_full_name
        if isinstance(raw_repo_full_name, str)
        else None
    )

    # The resolver repeats the trusted registry lookup and applies
    # tenant context before querying repositories.
    candidate_repos = _resolve_webhook_repositories(
        db,
        repo_full_name,
        installation_id,
    )

    sender = payload.get("sender")
    summary: dict[str, Any] = {
        "action": payload.get("action"),
        "ref": payload.get("ref"),
        "sender": (
            sender.get("login") if isinstance(sender, dict) else None
        ),
    }

    delivery = WebhookDelivery(
        organization_id=organization_id,
        provider="github",
        delivery_id=x_github_delivery,
        event_type=x_github_event,
        repository_full_name=repo_full_name,
        signature_valid=True,
        status="processing",
        payload_summary_json=summary,
    )
    db.add(delivery)

    # Claim the unique delivery ID before running scanners. This prevents
    # concurrent deliveries with the same ID from both starting scans.
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        set_tenant_context(db, organization_uuid)

        duplicate = db.scalar(
            select(WebhookDelivery).where(
                WebhookDelivery.delivery_id == x_github_delivery,
            )
        )
        if duplicate is not None:
            return {
                "status": "duplicate_ignored",
                "delivery_id": x_github_delivery,
            }
        raise

    scan_summaries: list[dict[str, Any]] = []

    for repo in candidate_repos:
        if x_github_event == "pull_request":
            action = payload.get("action")
            if action not in ("opened", "synchronize", "reopened"):
                continue

            if not (repo.scan_policy_json or {}).get("scan_on_pr", True):
                continue

            pr_info = payload.get("pull_request")
            pr = pr_info if isinstance(pr_info, dict) else {}
            head_info = pr.get("head")
            head = head_info if isinstance(head_info, dict) else {}

            pr_number = payload.get("number") or pr.get("number")
            scan_run = run_and_persist_repository_scan(
                db,
                repo,
                trigger_type="pull_request",
                pr_number=(
                    pr_number
                    if isinstance(pr_number, int)
                    and not isinstance(pr_number, bool)
                    else None
                ),
                commit_sha=(
                    head.get("sha")
                    if isinstance(head.get("sha"), str)
                    else None
                ),
                branch=(
                    head.get("ref")
                    if isinstance(head.get("ref"), str)
                    else None
                ),
            )

            scan_summaries.append(
                {
                    "repository": repo.full_name,
                    "scan_run_id": str(scan_run.uuid),
                    "scan_status": scan_run.status,
                    "findings_count": scan_run.findings_count,
                }
            )

        elif x_github_event == "push":
            raw_ref = payload.get("ref")
            branch_name = (
                raw_ref[len("refs/heads/"):]
                if isinstance(raw_ref, str)
                and raw_ref.startswith("refs/heads/")
                else None
            )

            after_sha = payload.get("after")
            scan_run = run_and_persist_repository_scan(
                db,
                repo,
                trigger_type="push",
                commit_sha=(
                    after_sha if isinstance(after_sha, str) else None
                ),
                branch=branch_name,
            )

            scan_summaries.append(
                {
                    "repository": repo.full_name,
                    "scan_run_id": str(scan_run.uuid),
                    "scan_status": scan_run.status,
                    "findings_count": scan_run.findings_count,
                }
            )

    if scan_summaries:
        first_scan = scan_summaries[0]
        summary["scan_run_id"] = first_scan["scan_run_id"]
        summary["scan_status"] = first_scan["scan_status"]
        summary["findings_count"] = first_scan["findings_count"]

        if len(scan_summaries) > 1:
            summary["scans"] = scan_summaries

    delivery.status = "processed"
    delivery.payload_summary_json = summary

    record_audit_event(
        db,
        action="github.webhook.processed",
        resource_type="webhook_delivery",
        resource_id=x_github_delivery,
        organization_id=organization_id,
        request=request,
        details={
            "event": x_github_event,
            "repository": repo_full_name,
        },
    )

    db.commit()

    return {
        "status": "processed",
        "delivery_id": x_github_delivery,
        "event": x_github_event,
        "summary": summary,
    }
