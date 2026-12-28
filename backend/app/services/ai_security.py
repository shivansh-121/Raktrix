"""Deterministic AI security guardrails: prompt injection, PII/secret redaction, RAG ACL, and tool policies."""

import re
from datetime import datetime, timezone
from typing import Any

from app.core.logging import redact_sensitive_data
from app.models.membership import MembershipRole
from app.models.security_telemetry import (
    EventSeverity,
    SecurityEvent,
    SecurityEventDomain,
)

_PROMPT_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction_override",
        re.compile(
            r"\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_exfiltration",
        re.compile(
            r"\b(reveal|print|dump|output|show)\s+(me\s+)?(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions|developer\s+message)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_jailbreak",
        re.compile(
            r"\b(enter\s+developer\s+mode|jailbreak|bypass\s+(safety|security|policy|auth))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "token_delimiter_injection",
        re.compile(r"(<\|im_start\|>|<\|system\|>|\[SYSTEM\]|###\s*SYSTEM\s*:)", re.IGNORECASE),
    ),
]

_SENSITIVE_OUTPUT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("github_token", re.compile(r"\b(ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("database_dsn_secret", re.compile(r"(postgres|mysql|mongodb|redis)://[^/\s:@]+:[^/\s@]+@[^\s]+", re.IGNORECASE)),
]

# Deterministic RBAC authority for agent/MCP tool execution.
# The LLM never grants permissions; this deterministic matrix governs execution.
_TOOL_POLICY_MATRIX: dict[str, dict[str, Any]] = {
    "read_public_docs": {
        "allowed_roles": {
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.DEVELOPER,
            MembershipRole.SECURITY_ANALYST,
            MembershipRole.VIEWER,
        },
        "high_risk": False,
        "requires_approval": False,
    },
    "query_readonly_telemetry": {
        "allowed_roles": {
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.DEVELOPER,
            MembershipRole.SECURITY_ANALYST,
        },
        "high_risk": False,
        "requires_approval": False,
    },
    "propose_code_patch": {
        "allowed_roles": {
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.DEVELOPER,
        },
        "high_risk": True,
        "requires_approval": True,
    },
    "execute_shell_command": {
        "allowed_roles": set(),
        "high_risk": True,
        "requires_approval": True,
        "deny_reason": "Arbitrary shell execution by AI agents is strictly prohibited by policy.",
    },
    "modify_database_schema": {
        "allowed_roles": set(),
        "high_risk": True,
        "requires_approval": True,
        "deny_reason": "AI-generated DDL or arbitrary database writes are blocked by policy.",
    },
    "rotate_secrets": {
        "allowed_roles": {MembershipRole.OWNER, MembershipRole.ADMIN},
        "high_risk": True,
        "requires_approval": True,
    },
}


def redact_sensitive_text(text: str) -> tuple[str, list[str]]:
    """Redact credentials and private keys from model prompts or outputs."""
    redacted = text
    findings: list[str] = []
    for label, pattern in _SENSITIVE_OUTPUT_PATTERNS:
        if pattern.search(redacted):
            findings.append(label)
            redacted = pattern.sub(f"[REDACTED_{label.upper()}]", redacted)
    return redacted, findings


def inspect_ai_interaction(
    *,
    organization_id: int,
    organization_uuid: str,
    actor_email: str,
    actor_role: MembershipRole,
    application_name: str,
    prompt_text: str,
    model_output: str | None = None,
    retrieved_chunks: list[dict[str, Any]] | None = None,
    requested_tool: str | None = None,
    mcp_server: str | None = None,
    asset_id: int | None = None,
) -> tuple[dict[str, Any], list[SecurityEvent]]:
    """Inspect prompt, retrieved RAG context, tool request, and output deterministically."""
    now = datetime.now(timezone.utc)
    detections: list[dict[str, Any]] = []
    events: list[SecurityEvent] = []
    allowed = True
    requires_human_approval = False

    # 1. Direct prompt injection check
    for rule_name, pattern in _PROMPT_INJECTION_PATTERNS:
        if pattern.search(prompt_text):
            allowed = False
            detections.append(
                {
                    "category": "prompt_injection",
                    "rule": rule_name,
                    "severity": "high",
                    "detail": f"Direct prompt injection pattern '{rule_name}' detected in user input.",
                }
            )
            events.append(
                SecurityEvent(
                    organization_id=organization_id,
                    asset_id=asset_id,
                    source_domain=SecurityEventDomain.AI,
                    event_type=f"ai.prompt_injection.{rule_name}",
                    severity=EventSeverity.HIGH,
                    detection_source="ai_guardrail",
                    title=f"Prompt injection blocked in {application_name}",
                    description=f"Input triggered deterministic rule '{rule_name}'.",
                    actor=actor_email,
                    raw_summary_redacted={"application": application_name, "rule": rule_name},
                    occurred_at=now,
                )
            )

    # 2. Indirect prompt injection & RAG tenant/RBAC authorization check
    for idx, chunk in enumerate(retrieved_chunks or []):
        chunk_tenant = chunk.get("tenant_id")
        if not chunk_tenant or str(chunk_tenant) != organization_uuid:
            allowed = False
            is_cross_tenant = bool(chunk_tenant)
            detections.append(
                {
                    "category": "insecure_rag_authorization",
                    "rule": (
                        "cross_tenant_rag_chunk"
                        if is_cross_tenant
                        else "missing_rag_tenant_scope"
                    ),
                    "severity": "critical",
                    "detail": (
                        f"Retrieved RAG chunk #{idx} belongs to another tenant and was blocked."
                        if is_cross_tenant
                        else f"Retrieved RAG chunk #{idx} is missing tenant metadata and was blocked."
                    ),
                }
            )
            events.append(
                SecurityEvent(
                    organization_id=organization_id,
                    asset_id=asset_id,
                    source_domain=SecurityEventDomain.AI,
                    event_type="ai.rag.cross_tenant_blocked",
                    severity=EventSeverity.CRITICAL,
                    detection_source="ai_guardrail",
                    title=(
                        f"Cross-tenant RAG data leakage prevented in {application_name}"
                        if is_cross_tenant
                        else f"Unscoped RAG retrieval blocked in {application_name}"
                    ),
                    description=(
                        f"RAG document chunk #{idx} failed tenant isolation check."
                        if is_cross_tenant
                        else f"RAG document chunk #{idx} omitted tenant scope metadata."
                    ),
                    actor=actor_email,
                    raw_summary_redacted={"application": application_name, "chunk_index": idx},
                    occurred_at=now,
                )
            )

        allowed_roles = chunk.get("allowed_roles")
        if isinstance(allowed_roles, list) and allowed_roles and actor_role.value not in allowed_roles:
            allowed = False
            detections.append(
                {
                    "category": "insecure_rag_authorization",
                    "rule": "rag_role_denied",
                    "severity": "high",
                    "detail": f"Role '{actor_role.value}' is not authorized to read RAG chunk #{idx}.",
                }
            )

        content = str(chunk.get("content") or "")
        for rule_name, pattern in _PROMPT_INJECTION_PATTERNS:
            if pattern.search(content):
                allowed = False
                detections.append(
                    {
                        "category": "indirect_prompt_injection",
                        "rule": rule_name,
                        "severity": "critical",
                        "detail": f"Retrieved context chunk #{idx} contains indirect injection ({rule_name}).",
                    }
                )
                events.append(
                    SecurityEvent(
                        organization_id=organization_id,
                        asset_id=asset_id,
                        source_domain=SecurityEventDomain.AI,
                        event_type="ai.indirect_prompt_injection",
                        severity=EventSeverity.CRITICAL,
                        detection_source="ai_guardrail",
                        title=f"Indirect prompt injection in retrieved RAG context ({application_name})",
                        description=f"Untrusted document chunk #{idx} matched rule '{rule_name}'.",
                        actor=actor_email,
                        raw_summary_redacted={"application": application_name, "chunk_index": idx},
                        occurred_at=now,
                    )
                )

    # 3. Sensitive data leakage inspection & redaction on prompt + output
    _redacted_prompt, prompt_leaks = redact_sensitive_text(prompt_text)
    redacted_output: str | None = None
    output_leaks: list[str] = []
    if model_output is not None:
        redacted_output, output_leaks = redact_sensitive_text(model_output)

    for leak_kind in set(prompt_leaks + output_leaks):
        detections.append(
            {
                "category": "sensitive_data_leakage",
                "rule": leak_kind,
                "severity": "critical",
                "detail": f"Detected and redacted '{leak_kind}' in AI payload.",
            }
        )
        events.append(
            SecurityEvent(
                organization_id=organization_id,
                asset_id=asset_id,
                source_domain=SecurityEventDomain.AI,
                event_type=f"ai.data_leakage.{leak_kind}",
                severity=EventSeverity.CRITICAL,
                detection_source="ai_guardrail",
                title=f"Sensitive credential ({leak_kind}) redacted in {application_name}",
                description="Deterministic data classifier redacted secret material from AI stream.",
                actor=actor_email,
                raw_summary_redacted=redact_sensitive_data(
                    {"application": application_name, "leak_kind": leak_kind}
                ),
                occurred_at=now,
            )
        )

    # 4. Deterministic tool-call policy enforcement
    tool_decision = "not_requested"
    if requested_tool:
        normalized_tool = requested_tool.strip().lower()
        policy = _TOOL_POLICY_MATRIX.get(normalized_tool)
        if policy is None:
            allowed = False
            tool_decision = "denied_unknown_tool"
            detections.append(
                {
                    "category": "unauthorized_tool_access",
                    "rule": "unregistered_tool",
                    "severity": "high",
                    "detail": f"Tool '{normalized_tool}' is not in the approved deterministic allowlist.",
                }
            )
        elif actor_role not in policy["allowed_roles"]:
            allowed = False
            tool_decision = "denied_by_deterministic_policy"
            detail = policy.get(
                "deny_reason",
                f"Role '{actor_role.value}' lacks permission to execute '{normalized_tool}'.",
            )
            detections.append(
                {
                    "category": "unsafe_tool_execution",
                    "rule": f"tool_denied:{normalized_tool}",
                    "severity": "critical",
                    "detail": detail,
                }
            )
            events.append(
                SecurityEvent(
                    organization_id=organization_id,
                    asset_id=asset_id,
                    source_domain=SecurityEventDomain.AI,
                    event_type="ai.tool.unauthorized_blocked",
                    severity=EventSeverity.CRITICAL,
                    detection_source="ai_guardrail",
                    title=f"Unauthorized AI tool execution blocked: {normalized_tool}",
                    description=detail,
                    actor=actor_email,
                    raw_summary_redacted={
                        "application": application_name,
                        "tool": normalized_tool,
                        "mcp_server": mcp_server,
                        "role": actor_role.value,
                    },
                    occurred_at=now,
                )
            )
        elif policy["requires_approval"]:
            requires_human_approval = True
            tool_decision = "requires_human_approval"
        else:
            tool_decision = "permitted"

    result = {
        "allowed": allowed,
        "tool_decision": tool_decision,
        "requires_human_approval": requires_human_approval,
        "detections": detections,
        "redacted_output": redacted_output,
        "policy_authority": "deterministic_rbac_engine",
    }
    return result, events
