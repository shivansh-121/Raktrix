"""GitHub App authentication, webhook verification, and repository scan persistence."""

import hashlib
import hmac
import os
import re
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.asset import Asset, AssetStatus
from app.models.repository import Repository
from app.models.vulnerability import (
    ScanRun,
    SecurityFinding,
    Vulnerability,
    VulnerabilityStatus,
)
from app.scanners.runner import NormalizedFinding, execute_repository_scan


def github_app_configured() -> bool:
    """Return True only when GitHub App ID and private key are configured."""
    return bool(settings.GITHUB_APP_ID.strip() and settings.GITHUB_APP_PRIVATE_KEY.strip())


def generate_github_app_jwt() -> str | None:
    """Generate a short-lived RS256 GitHub App JWT when credentials are configured."""
    if not github_app_configured():
        return None
    now = datetime.now(timezone.utc)
    payload = {
        "iat": int((now - timedelta(seconds=60)).timestamp()),
        "exp": int((now + timedelta(minutes=9)).timestamp()),
        "iss": settings.GITHUB_APP_ID.strip(),
    }
    private_key = settings.GITHUB_APP_PRIVATE_KEY.replace("\\n", "\n")
    return jwt.encode(payload, private_key, algorithm="RS256")


def verify_github_webhook_signature(
    secret: str,
    payload_body: bytes,
    signature_header: str | None,
) -> bool:
    """Validate GitHub X-Hub-Signature-256 header using constant-time comparison."""
    if not secret or not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        payload_body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


_REPO_FULL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
def _repository_root() -> Path:
    """Return the configured repository root as a resolved absolute path."""
    return Path(settings.REPOSITORY_ROOT).expanduser().resolve()


def resolve_local_repository_path(raw_path: str) -> Path:
    """Resolve a tenant-provided repository path inside the configured root."""
    candidate = Path(raw_path.strip())
    if not raw_path.strip() or candidate.is_absolute():
        raise ValueError("local_path must be a relative path inside REPOSITORY_ROOT")

    root = _repository_root()
    resolved = (root / candidate).resolve()
    try:
        relative = resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError("local_path escapes REPOSITORY_ROOT") from exc

    if relative == Path("."):
        raise ValueError("local_path must identify a repository directory")
    return resolved


def validate_local_repository_path(raw_path: str) -> str:
    """Validate and normalize a tenant-provided repository path."""
    resolved = resolve_local_repository_path(raw_path)
    return resolved.relative_to(_repository_root()).as_posix()


def resolve_or_checkout_repository(
    db: Session,
    repository: Repository,
    *,
    allow_clone: bool = True,
) -> Path | None:
    """Resolve an existing local repository checkout or shallow-clone public GitHub repos."""
    if repository.local_path:
        try:
            explicit_dir: Path | None = resolve_local_repository_path(repository.local_path)
        except ValueError:
            explicit_dir = None
        if explicit_dir is not None and explicit_dir.is_dir():
            return explicit_dir

    if not _REPO_FULL_NAME_RE.match(repository.full_name):
        return None

    repository_root = _repository_root()
    cached_dir = (repository_root / repository.full_name.replace("/", "__")).resolve()
    if cached_dir.is_dir():
        repository.local_path = str(cached_dir.relative_to(repository_root))
        if repository.asset_id is not None:
            asset = db.get(Asset, repository.asset_id)
            if asset is not None:
                asset.status = AssetStatus.ACTIVE
        return cached_dir

    if not allow_clone:
        return None

    git_bin = shutil.which("git")
    if not git_bin:
        return None

    repository_root.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = subprocess.run(
            [
                git_bin,
                "clone",
                "--depth",
                "1",
                "--",
                f"https://github.com/{repository.full_name}.git",
                str(cached_dir),
            ],
            capture_output=True,
            text=True,
            timeout=90,
            shell=False,
            env=env,
            check=False,
        )
        if proc.returncode == 0 and cached_dir.is_dir():
            repository.local_path = str(cached_dir.relative_to(repository_root))
            if repository.asset_id is not None:
                asset = db.get(Asset, repository.asset_id)
                if asset is not None:
                    asset.status = AssetStatus.ACTIVE
            return cached_dir
    except Exception:
        pass
    return None


def _repository_scoped_fingerprint(repository_id: int, finding_fingerprint: str) -> str:
    """Bind a scanner fingerprint to a repository so duplicate findings cannot collide."""
    return hashlib.sha256(
        f"repo:{repository_id}|{finding_fingerprint}".encode("utf-8")
    ).hexdigest()


def run_and_persist_repository_scan(
    db: Session,
    repository: Repository,
    *,
    trigger_type: str,
    pr_number: int | None = None,
    commit_sha: str | None = None,
    branch: str | None = None,
) -> ScanRun:
    """Execute configured local scanners (when a valid checkout exists) and persist findings."""
    now = datetime.now(timezone.utc)
    policy = repository.scan_policy_json or {}
    local_dir = resolve_or_checkout_repository(
        db,
        repository,
        allow_clone=(trigger_type == "manual"),
    )

    if local_dir is None or not local_dir.is_dir():
        scanners_status = {
            "gitleaks": "awaiting_local_checkout_or_agent",
            "semgrep": "awaiting_local_checkout_or_agent",
            "trivy": "awaiting_local_checkout_or_agent",
        }
        run_status = "awaiting_checkout"
        normalized: list[NormalizedFinding] = []
    else:
        scanners_status, normalized = execute_repository_scan(local_dir, policy)
        completed_count = sum(1 for st in scanners_status.values() if st == "completed")
        failed_count = sum(1 for st in scanners_status.values() if st == "failed")
        if completed_count == 0 and failed_count == 0:
            if all(st == "skipped_by_policy" for st in scanners_status.values()):
                run_status = "skipped_by_policy"
            else:
                run_status = "completed_with_warnings"
        elif failed_count > 0 or any(
            st in ("binary_unavailable", "skipped_by_policy") for st in scanners_status.values()
        ):
            run_status = "completed_with_warnings"
        else:
            run_status = "completed"

    pr_check_status: str | None = None
    if pr_number is not None and policy.get("publish_pr_checks"):
        pr_check_status = (
            "ready_for_github_api"
            if github_app_configured()
            else "awaiting_github_app_credentials"
        )

    scan_run = ScanRun(
        organization_id=repository.organization_id,
        repository_id=repository.id,
        trigger_type=trigger_type,
        pr_number=pr_number,
        commit_sha=commit_sha,
        branch=branch or repository.default_branch,
        status=run_status,
        scanners_executed_json=scanners_status,
        findings_count=len(normalized),
        summary_json={
            "repository": repository.full_name,
            "by_severity": _count_severities(normalized),
        },
        pr_check_status=pr_check_status,
        started_at=now,
        completed_at=datetime.now(timezone.utc),
    )
    db.add(scan_run)
    db.flush()

    for finding in normalized:
        scoped_fingerprint = _repository_scoped_fingerprint(repository.id, finding.fingerprint)
        vuln = db.scalar(
            select(Vulnerability).where(
                Vulnerability.organization_id == repository.organization_id,
                Vulnerability.fingerprint == scoped_fingerprint,
            )
        )
        if vuln is None:
            legacy_vuln = db.scalar(
                select(Vulnerability).where(
                    Vulnerability.organization_id == repository.organization_id,
                    Vulnerability.fingerprint == finding.fingerprint,
                    Vulnerability.repository_id == repository.id,
                )
            )
            if legacy_vuln is not None:
                legacy_vuln.fingerprint = scoped_fingerprint
                vuln = legacy_vuln
        if vuln is None:
            vuln = Vulnerability(
                organization_id=repository.organization_id,
                repository_id=repository.id,
                asset_id=repository.asset_id,
                fingerprint=scoped_fingerprint,
                title=finding.title[:255],
                description=finding.description,
                category=finding.category,
                severity=finding.severity,
                status=VulnerabilityStatus.OPEN,
                scanner_source=finding.scanner_source,
                rule_id=finding.rule_id,
                cve_id=finding.cve_id,
                file_path=finding.file_path,
                line_number=finding.line_number,
                code_snippet_redacted=finding.code_snippet_redacted,
                remediation_guidance=finding.remediation_guidance,
                first_detected_at=now,
                last_detected_at=now,
            )
            db.add(vuln)
            db.flush()
        else:
            vuln.last_detected_at = now
            vuln.code_snippet_redacted = finding.code_snippet_redacted
            if vuln.status == VulnerabilityStatus.RESOLVED:
                vuln.status = VulnerabilityStatus.OPEN
                vuln.resolved_at = None

        db.add(
            SecurityFinding(
                organization_id=repository.organization_id,
                scan_run_id=scan_run.id,
                vulnerability_id=vuln.id,
                detection_type="confirmed_scanner_finding",
                scanner_source=finding.scanner_source,
                evidence_json=finding.evidence_json,
            )
        )

    repository.last_scanned_at = now
    repository.last_scan_status = run_status
    return scan_run


def _count_severities(findings: list[NormalizedFinding]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for item in findings:
        counts[item.severity.value] += 1
    return counts
