"""Outbound authenticated customer-side security agent client."""

import logging
import platform
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

import httpx

from raktrix_agent.config_verify import verify_signed_config
from raktrix_agent.queue import LocalRetryQueue
from raktrix_agent.sanitizer import sanitize_outbound_finding

AGENT_VERSION = "0.1.0"


class CustomerSecurityAgent:
    """Hybrid security agent running inside customer infrastructure."""

    def __init__(
        self,
        *,
        control_plane_url: str,
        state_dir: Path,
        agent_name: str,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.control_plane_url = control_plane_url.rstrip("/")
        self.state_dir = state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.agent_name = agent_name
        self.agent_id: str | None = None
        self.agent_key: str | None = None
        self.public_key_b64: str | None = None
        self.approved_config: dict[str, Any] = {}
        self.queue = LocalRetryQueue(self.state_dir / "pending_findings.jsonl")

        self.logger = logging.getLogger(f"raktrix_agent.{agent_name}")
        self.logger.setLevel(logging.INFO)
        if not self.logger.handlers:
            handler = RotatingFileHandler(
                self.state_dir / "agent.log",
                maxBytes=1_000_000,
                backupCount=3,
                encoding="utf-8",
            )
            self.logger.addHandler(handler)

        self._http = httpx.Client(timeout=10.0, transport=transport)

    def enroll(self, enrollment_token: str) -> dict[str, Any]:
        """Enroll agent with control plane using single-use token."""
        resp = self._http.post(
            f"{self.control_plane_url}/agents/enroll",
            json={
                "enrollment_token": enrollment_token,
                "name": self.agent_name,
                "hostname": platform.node() or "customer-host",
                "os_platform": platform.system().lower(),
                "agent_version": AGENT_VERSION,
            },
        )
        resp.raise_for_status()
        data = resp.json()
        if not verify_signed_config(
            data["approved_config"],
            data.get("config_signature"),
            data["config_public_key_b64"],
        ):
            raise RuntimeError("Refused unsigned or tampered control plane configuration")

        self.agent_id = data["agent_id"]
        self.agent_key = data["agent_key"]
        self.public_key_b64 = data["config_public_key_b64"]
        self.approved_config = data["approved_config"]
        self.logger.info("Enrolled agent %s", self.agent_id)
        return data

    def apply_signed_config(self, config: dict[str, Any], signature: str | None) -> bool:
        """Verify signature before accepting any updated configuration."""
        if not self.public_key_b64:
            return False
        if not verify_signed_config(config, signature, self.public_key_b64):
            self.logger.warning("Rejected unsigned or invalidly signed config")
            return False
        self.approved_config = config
        return True

    def heartbeat(self) -> dict[str, Any]:
        """Send outbound heartbeat and apply verified signed config."""
        if not self.agent_key:
            raise RuntimeError("Agent is not enrolled")
        resp = self._http.post(
            f"{self.control_plane_url}/agents/heartbeat",
            headers={"X-Raktrix-Agent-Key": self.agent_key},
            params={"agent_version": AGENT_VERSION},
        )
        resp.raise_for_status()
        data = resp.json()
        if not self.apply_signed_config(data["approved_config"], data.get("config_signature")):
            raise RuntimeError("Control plane returned invalidly signed configuration")
        return data

    def ship_findings(
        self,
        findings: list[dict[str, Any]],
        repository_full_name: str | None = None,
    ) -> dict[str, Any]:
        """Sanitize findings locally and upload over authenticated outbound connection."""
        if not self.agent_key:
            raise RuntimeError("Agent is not enrolled")

        sanitized = [sanitize_outbound_finding(item) for item in findings]
        pending = self.queue.pending()
        batches = [*pending]
        if sanitized:
            batches.append(
                {
                    "repository_full_name": repository_full_name,
                    "findings": sanitized,
                }
            )
        if not batches:
            self.queue.clear()
            return {"accepted": True, "skipped_empty": True}

        failed_index: int | None = None
        error_text = ""
        response_payload: dict[str, Any] | None = None
        for index, queued_batch in enumerate(batches):
            try:
                resp = self._http.post(
                    f"{self.control_plane_url}/agents/findings/ingest",
                    headers={"X-Raktrix-Agent-Key": self.agent_key},
                    json=queued_batch,
                )
                resp.raise_for_status()
                if index == len(batches) - 1:
                    response_payload = resp.json()
            except Exception as exc:
                failed_index = index
                error_text = str(exc)
                break

        if failed_index is not None:
            self.queue.replace(batches[failed_index:])
            self.logger.warning(
                "Control plane unreachable; spooled %d pending batch(es) locally (%s)",
                len(batches) - failed_index,
                error_text,
            )
            return {"accepted": False, "spooled": True, "error": error_text}

        self.queue.clear()
        return response_payload if response_payload is not None else {"accepted": True}
