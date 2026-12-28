"""Pydantic schemas for Customer-Side Hybrid Security Agents."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.agent import AgentStatus


class AgentEnrollmentCreate(BaseModel):
    """Create a single-use revocable enrollment token for a customer agent."""

    label: str = Field(min_length=2, max_length=255)
    expires_in_hours: int = Field(default=24, ge=1, le=168)

    @field_validator("label", mode="before")
    @classmethod
    def strip_label(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value


class AgentEnrollmentCreatedResponse(BaseModel):
    """Returned once with the raw enrollment token."""

    id: uuid.UUID
    label: str
    token_prefix: str
    enrollment_token: str
    expires_at: datetime


class AgentEnrollRequest(BaseModel):
    """Agent-side enrollment request presenting a single-use enrollment token."""

    enrollment_token: str = Field(min_length=16, max_length=255)
    name: str = Field(min_length=2, max_length=255)
    hostname: str = Field(min_length=1, max_length=255)
    os_platform: str = Field(min_length=2, max_length=80)
    agent_version: str = Field(default="0.1.0", min_length=1, max_length=40)

    @field_validator(
        "enrollment_token",
        "name",
        "hostname",
        "os_platform",
        "agent_version",
        mode="before",
    )
    @classmethod
    def strip_agent_fields(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value


class AgentEnrollResponse(BaseModel):
    """Issued upon successful enrollment with revocable agent key and signed config."""

    agent_id: uuid.UUID
    agent_key: str
    config_public_key_b64: str
    approved_config: dict[str, Any]
    config_signature: str


class AgentConfigUpdateRequest(BaseModel):
    """Update approved local-only scanning configuration for an agent."""

    scan_interval_seconds: int = Field(default=300, ge=30, le=86400)
    enable_gitleaks: bool = True
    enable_semgrep: bool = True
    enable_trivy: bool = True
    upload_source_code: bool = False
    allow_remote_shell: bool = False

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="after")
    def reject_forbidden_capabilities(self) -> "AgentConfigUpdateRequest":
        if self.upload_source_code or self.allow_remote_shell:
            raise ValueError(
                "upload_source_code and allow_remote_shell are forbidden by policy"
            )
        return self


class AgentResponse(BaseModel):
    """Control-plane representation of an enrolled customer security agent."""

    id: uuid.UUID
    name: str
    hostname: str
    os_platform: str
    agent_version: str
    api_key_prefix: str
    status: AgentStatus
    approved_config_json: dict[str, Any]
    config_signature: str
    last_heartbeat_at: datetime | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AgentFindingIngestItem(BaseModel):
    """Sanitized finding shipped from a customer agent (never raw secrets or source code)."""

    title: str = Field(min_length=2, max_length=255)
    description: str = Field(min_length=2, max_length=2000)
    category: str = Field(default="sast", max_length=60)
    severity: str = Field(default="medium", max_length=20)
    scanner_source: str = Field(default="agent", max_length=60)
    rule_id: str | None = Field(default=None, max_length=160)
    file_path: str | None = Field(default=None, max_length=512)
    line_number: int | None = Field(default=None, ge=0)
    code_snippet_redacted: str | None = Field(default=None, max_length=1000)
    remediation_guidance: str | None = Field(default=None, max_length=2000)


class AgentFindingsIngestRequest(BaseModel):
    """Batch of sanitized findings from an enrolled customer agent."""

    repository_full_name: str | None = Field(default=None, max_length=255)
    findings: list[AgentFindingIngestItem] = Field(min_length=1, max_length=200)
