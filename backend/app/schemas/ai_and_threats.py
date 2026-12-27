"""Pydantic schemas for AI Security Guardrails and Threat Center Incidents."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.models.incident import IncidentSeverity, IncidentStatus


class RAGChunkInput(BaseModel):
    """Retrieved document chunk verified for tenant/role authorization and indirect injection."""

    content: str = Field(min_length=1, max_length=10000)
    tenant_id: str | None = None
    allowed_roles: list[str] | None = None


class AIInspectRequest(BaseModel):
    """Request to inspect an AI prompt, RAG context, tool call, or model output."""

    application_name: str = Field(default="Default AI Agent", min_length=2, max_length=120)
    prompt_text: str = Field(min_length=1, max_length=16000)
    model_output: str | None = Field(default=None, max_length=16000)
    retrieved_chunks: list[RAGChunkInput] = Field(default_factory=list, max_length=20)
    requested_tool: str | None = Field(default=None, max_length=120)
    mcp_server: str | None = Field(default=None, max_length=120)


class AIInspectResponse(BaseModel):
    """Deterministic inspection and redaction outcome."""

    allowed: bool
    tool_decision: str
    requires_human_approval: bool
    detections: list[dict[str, Any]]
    redacted_output: str | None
    policy_authority: str


class IncidentUpdateRequest(BaseModel):
    """Update incident status, assigned analyst, or notes."""

    status: IncidentStatus | None = None
    assigned_analyst_email: str | None = Field(default=None, max_length=255)
    investigation_notes: str | None = Field(default=None, max_length=5000)


class IncidentResponse(BaseModel):
    """Public Threat Center incident representation."""

    id: uuid.UUID
    title: str
    category: str
    severity: IncidentSeverity
    status: IncidentStatus
    detection_source: str
    summary: str
    affected_assets_json: list[str]
    evidence_refs_json: list[dict[str, Any]]
    ai_investigation_json: dict[str, Any] | None
    assigned_analyst_email: str | None
    remediation_steps: str | None
    investigation_notes: str | None
    first_detected_at: datetime
    last_observed_at: datetime
    resolved_at: datetime | None

    model_config = ConfigDict(from_attributes=True)
