"""Phase 6 hybrid customer security agent enrollment, signing, sanitization, and revocation tests."""

import sys
from pathlib import Path

from fastapi.testclient import TestClient

from tests.conftest import create_organization, register_and_login

REPO_ROOT = Path(__file__).resolve().parents[2]
AGENT_DIR = REPO_ROOT / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from raktrix_agent.client import CustomerSecurityAgent  # noqa: E402
from raktrix_agent.config_verify import verify_signed_config  # noqa: E402
from raktrix_agent.sanitizer import sanitize_outbound_finding  # noqa: E402


def test_agent_sanitizer_strips_source_and_redacts_secrets() -> None:
    raw_finding = {
        "title": "Secret leaked",
        "description": "Token found in config",
        "raw_source": "entire file contents should never leave",
        "database_password": "secret",
        "code_snippet_redacted": "OPENAI_KEY=sk-projAbCdEfGhIjKlMnOpQrStUvWxYz",
    }
    cleaned = sanitize_outbound_finding(raw_finding)
    assert "raw_source" not in cleaned
    assert "database_password" not in cleaned
    assert "sk-proj" not in cleaned["code_snippet_redacted"]
    assert "[REDACTED_LOCAL_SECRET]" in cleaned["code_snippet_redacted"]


def test_hybrid_agent_enroll_signed_config_ship_and_revoke(
    client: TestClient,
    tmp_path: Path,
) -> None:
    _owner, headers, _ = register_and_login(client, email="agentops@acme.io")
    org = create_organization(client, headers, name="Hybrid Agent Org")
    org_id = org["id"]

    enr = client.post(
        f"/api/v1/organizations/{org_id}/agents/enrollments",
        json={"label": "Prod VPC Agent", "expires_in_hours": 12},
        headers=headers,
    )
    assert enr.status_code == 201, enr.text
    enr_token = enr.json()["enrollment_token"]
    assert enr_token.startswith("rk_enr_")

    # Point agent client at FastAPI TestClient using ASGI-compatible httpx transport adapter
    # Note: TestClient exposes ._transport / we can pass client transport directly!
    agent = CustomerSecurityAgent(
        control_plane_url="http://testserver/api/v1",
        state_dir=tmp_path / "agent_state",
        agent_name="vpc-scanner-01",
        transport=client._transport,
    )

    enrolled = agent.enroll(enr_token)
    assert enrolled["agent_key"].startswith("rk_agt_")
    pub_key = enrolled["config_public_key_b64"]

    # Reject tampered/unsigned configuration
    tampered = dict(enrolled["approved_config"])
    tampered["scan_interval_seconds"] = 5
    assert verify_signed_config(tampered, enrolled["config_signature"], pub_key) is False
    assert verify_signed_config(enrolled["approved_config"], None, pub_key) is False
    assert agent.apply_signed_config(tampered, enrolled["config_signature"]) is False

    # Re-using single-use enrollment token is rejected
    reuse = client.post(
        "/api/v1/agents/enroll",
        json={
            "enrollment_token": enr_token,
            "name": "Rogue",
            "hostname": "rogue-host",
            "os_platform": "linux",
        },
    )
    assert reuse.status_code == 401

    # Update config from control plane -> signed -> accepted on heartbeat
    cfg_upd = client.post(
        f"/api/v1/organizations/{org_id}/agents/{enrolled['agent_id']}/config",
        json={
            "scan_interval_seconds": 600,
            "enable_gitleaks": True,
            "enable_semgrep": True,
            "enable_trivy": False,
        },
        headers=headers,
    )
    assert cfg_upd.status_code == 200
    hb = agent.heartbeat()
    assert hb["approved_config"]["scan_interval_seconds"] == 600
    assert agent.approved_config["scan_interval_seconds"] == 600

    # Ship sanitized finding -> stored in control plane vulnerabilities
    ship_res = agent.ship_findings(
        [
            {
                "title": "Exposed GitHub token in local script",
                "description": "Gitleaks rule triggered locally",
                "category": "secret_exposure",
                "severity": "critical",
                "scanner_source": "gitleaks",
                "file_path": "scripts/deploy.sh",
                "line_number": 12,
                "raw_source": "SHOULD_BE_STRIPPED",
                "code_snippet_redacted": "TOKEN=ghp_1234567890abcdefghijklmnop",
            }
        ],
        repository_full_name="acme/deploy-scripts",
    )
    assert ship_res["accepted"] is True
    assert ship_res["new_vulnerabilities"] == 1

    vulns = client.get(f"/api/v1/organizations/{org_id}/vulnerabilities", headers=headers).json()
    assert len(vulns) == 1
    assert "ghp_" not in (vulns[0]["code_snippet_redacted"] or "")

    # Revoke agent -> subsequent heartbeat & ingest rejected (401)
    rev = client.post(
        f"/api/v1/organizations/{org_id}/agents/{enrolled['agent_id']}/revoke",
        headers=headers,
    )
    assert rev.status_code == 200
    assert rev.json()["status"] == "revoked"

    hb_after = client.post(
        "/api/v1/agents/heartbeat",
        headers={"X-Raktrix-Agent-Key": enrolled["agent_key"]},
    )
    assert hb_after.status_code == 401
