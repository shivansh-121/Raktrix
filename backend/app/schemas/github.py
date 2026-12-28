"""Pydantic schemas for GitHub integrations, repositories, scans, and vulnerabilities."""

import re
import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.integration import IntegrationProvider, IntegrationStatus
from app.models.vulnerability import (
    VulnerabilityCategory,
    VulnerabilitySeverity,
    VulnerabilityStatus,
)


class GitHubAppInstallRequest(BaseModel):
    """Connect GitHub App installation metadata (never accepts raw personal tokens)."""

    account_login: str = Field(min_length=1, max_length=255)
    external_installation_id: str | None = Field(default=None, max_length=120)

    @field_validator("account_login", "external_installation_id", mode="before")
    @classmethod
    def strip_inputs(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value


class IntegrationResponse(BaseModel):
    """External integration representation."""

    id: uuid.UUID
    provider: IntegrationProvider
    name: str
    account_login: str | None
    external_installation_id: str | None
    status: IntegrationStatus
    permissions_json: dict[str, Any] | None
    last_verified_at: datetime | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class GitHubStatusResponse(BaseModel):
    """Honest status of GitHub App configuration, webhook secret, and local scanners."""

    github_app_configured: bool
    webhook_secret_configured: bool
    integration: IntegrationResponse | None
    scanners: dict[str, dict[str, Any]]


class ScanPolicyPayload(BaseModel):
    """Per-repository scanner configuration."""

    enable_gitleaks: bool = True
    enable_semgrep: bool = True
    enable_trivy: bool = True
    scan_on_pr: bool = True
    publish_pr_checks: bool = False


class RepositoryCreate(BaseModel):
    """Register a GitHub repository by owner/repo or full GitHub URL."""

    full_name: str = Field(min_length=3, max_length=255, pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
    default_branch: str = Field(default="main", min_length=1, max_length=120)
    local_path: str | None = Field(default=None, max_length=512)
    is_private: bool = True
    scan_policy_json: ScanPolicyPayload = Field(default_factory=ScanPolicyPayload)

    @field_validator("full_name", mode="before")
    @classmethod
    def normalize_github_url_or_slug(cls, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        cleaned = value.strip().rstrip("/")
        match = re.match(
            r"^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$",
            cleaned,
            re.IGNORECASE,
        )
        if match:
            return match.group(1)
        if cleaned.endswith(".git"):
            cleaned = cleaned[:-4]
        return cleaned

    @field_validator("default_branch", mode="before")
    @classmethod
    def strip_default_branch(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value


class RepositoryUpdate(BaseModel):
    """Update repository branch, local checkout path, or scan policy."""

    default_branch: str | None = Field(default=None, min_length=1, max_length=120)
    local_path: str | None = Field(default=None, max_length=512)
    scan_policy_json: ScanPolicyPayload | None = None

    @field_validator("default_branch", mode="before")
    @classmethod
    def strip_default_branch(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value


class RepositoryResponse(BaseModel):
    """Public repository summary."""

    id: uuid.UUID
    asset_id: uuid.UUID | None
    full_name: str
    default_branch: str
    local_path: str | None
    is_private: bool
    scan_policy_json: dict[str, Any]
    last_scanned_at: datetime | None
    last_scan_status: str | None
    created_at: datetime


class ScanTriggerRequest(BaseModel):
    """Optional parameters for triggering a manual or simulated PR scan."""

    branch: str | None = Field(default=None, max_length=120)
    commit_sha: str | None = Field(default=None, max_length=64)
    pr_number: int | None = Field(default=None, ge=1)


class ScanRunResponse(BaseModel):
    """Scan run execution summary."""

    id: uuid.UUID
    repository_id: uuid.UUID
    repository_name: str
    trigger_type: str
    pr_number: int | None
    commit_sha: str | None
    branch: str | None
    status: str
    scanners_executed_json: dict[str, Any]
    findings_count: int
    summary_json: dict[str, Any] | None
    pr_check_status: str | None
    started_at: datetime
    completed_at: datetime | None


class WebhookDeliveryResponse(BaseModel):
    """Deduplicated GitHub webhook delivery event."""

    id: uuid.UUID
    delivery_id: str
    event_type: str
    repository_full_name: str | None
    signature_valid: bool
    status: str
    payload_summary_json: dict[str, Any] | None
    received_at: datetime


class VulnerabilityResponse(BaseModel):
    """Normalized tenant vulnerability record."""

    id: uuid.UUID
    repository_id: uuid.UUID | None
    asset_id: uuid.UUID | None
    title: str
    description: str
    category: VulnerabilityCategory
    severity: VulnerabilitySeverity
    status: VulnerabilityStatus
    scanner_source: str
    rule_id: str | None
    cve_id: str | None
    file_path: str | None
    line_number: int | None
    code_snippet_redacted: str | None
    remediation_guidance: str | None
    first_detected_at: datetime
    last_detected_at: datetime
    resolved_at: datetime | None


class VulnerabilityStatusUpdate(BaseModel):
    """Update vulnerability workflow status."""

    status: VulnerabilityStatus


class VulnerabilityAnalysisResponse(BaseModel):
    """Untrusted-input-safe deterministic + AI advisory vulnerability breakdown."""

    vulnerability_id: uuid.UUID
    detection_classification: str
    summary: str
    potential_impact: str
    secure_pattern_recommendation: str
    requires_developer_approval: bool
    ai_provider_status: str
