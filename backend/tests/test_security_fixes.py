"""Regression tests for reviewed security and reliability fixes."""

import hashlib
import hmac
import json
import sys
import uuid
from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.config import settings
from app.database.session import SessionLocal
from app.models import Organization, Repository, SecurityPolicy, Vulnerability
from app.models.governance import PolicyEnforcementMode, PolicyType
from app.models.vulnerability import (
    VulnerabilityCategory,
    VulnerabilitySeverity,
    VulnerabilityStatus,
)
from app.scanners.runner import NormalizedFinding
from app.services import github_service
from app.services.policy_engine import evaluate_policies
from app.services.policy_integrity import policy_integrity_hash
from tests.conftest import create_organization, register_and_login

REPO_ROOT = Path(__file__).resolve().parents[2]
AGENT_DIR = REPO_ROOT / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from raktrix_agent.client import CustomerSecurityAgent  # noqa: E402
from raktrix_agent.queue import LocalRetryQueue  # noqa: E402
from raktrix_agent.sanitizer import sanitize_outbound_finding  # noqa: E402


def _sign_body(secret: str, body: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def test_repository_scan_fingerprints_are_repository_scoped(
    client: TestClient,
    tmp_path: Path,
    monkeypatch,
) -> None:
    _owner, headers, _ = register_and_login(client, email="fingerprint@acme.io")
    org = create_organization(client, headers, name="Fingerprint Org")

    finding = NormalizedFinding(
        title="SQL injection",
        description="Unsafe SQL construction",
        category=VulnerabilityCategory.SAST,
        severity=VulnerabilitySeverity.HIGH,
        scanner_source="semgrep",
        rule_id="python.sqli",
        cve_id=None,
        file_path="app.py",
        line_number=10,
        code_snippet_redacted="execute(...)",
        remediation_guidance="Use parameterized queries",
    )
    monkeypatch.setattr(
        github_service,
        "execute_repository_scan",
        lambda _local_dir, _policy: (
            {"gitleaks": "completed", "semgrep": "completed", "trivy": "completed"},
            [finding],
        ),
    )
    (tmp_path / "repo-a").mkdir()
    (tmp_path / "repo-b").mkdir()
    monkeypatch.setattr(settings, "REPOSITORY_ROOT", str(tmp_path))

    with SessionLocal() as db:
        org_row = db.scalar(
            select(Organization).where(Organization.uuid == uuid.UUID(org["id"]))
        )
        assert org_row is not None
        repo_a = Repository(
            organization_id=org_row.id,
            full_name="acme/repo-a",
            local_path="repo-a",
        )
        repo_b = Repository(
            organization_id=org_row.id,
            full_name="acme/repo-b",
            local_path="repo-b",
        )
        db.add_all([repo_a, repo_b])
        db.flush()

        legacy = Vulnerability(
            organization_id=org_row.id,
            repository_id=repo_a.id,
            fingerprint=finding.fingerprint,
            title="Legacy finding",
            description="Legacy unscoped finding",
            category=finding.category,
            severity=finding.severity,
            status=VulnerabilityStatus.OPEN,
            scanner_source=finding.scanner_source,
        )
        db.add(legacy)
        db.commit()
        legacy_id = legacy.id

        github_service.run_and_persist_repository_scan(db, repo_a, trigger_type="push")
        db.commit()
        adopted = db.get(Vulnerability, legacy_id)
        assert adopted is not None
        assert adopted.fingerprint == github_service._repository_scoped_fingerprint(
            repo_a.id, finding.fingerprint
        )

        github_service.run_and_persist_repository_scan(db, repo_b, trigger_type="push")
        db.commit()
        github_service.run_and_persist_repository_scan(db, repo_a, trigger_type="push")
        db.commit()

        vulns = db.scalars(
            select(Vulnerability).where(Vulnerability.organization_id == org_row.id)
        ).all()
        assert len(vulns) == 2
        assert {row.repository_id for row in vulns} == {repo_a.id, repo_b.id}


def test_github_webhook_scopes_shared_repository_names(
    client: TestClient,
    monkeypatch,
) -> None:
    _owner_a, headers_a, _ = register_and_login(client, email="owner-a@acme.io")
    _owner_b, headers_b, _ = register_and_login(client, email="owner-b@acme.io")
    org_a = create_organization(client, headers_a, name="Tenant A")
    org_b = create_organization(client, headers_b, name="Tenant B")

    for org, headers, login, installation_id in (
        (org_a, headers_a, "acme-a", "111"),
        (org_b, headers_b, "acme-b", "222"),
    ):
        configured = client.post(
            f"/api/v1/organizations/{org['id']}/github/integrations",
            json={"account_login": login, "external_installation_id": installation_id},
            headers=headers,
        )
        assert configured.status_code == 201, configured.text
        connected = client.post(
            f"/api/v1/organizations/{org['id']}/github/repositories",
            json={"full_name": "shared/service"},
            headers=headers,
        )
        assert connected.status_code == 201, connected.text

    secret = "whsec_scoping_test_secret"
    monkeypatch.setattr(settings, "GITHUB_WEBHOOK_SECRET", secret)

    def post_push(delivery_id: str, *, installation: int | None, owner: str) -> dict:
        payload = {
            "ref": "refs/heads/main",
            "after": "deadbeef",
            "repository": {"full_name": "Shared/Service", "owner": {"login": owner}},
            "sender": {"login": "octocat"},
        }
        if installation is not None:
            payload["installation"] = {"id": installation}
        body = json.dumps(payload).encode("utf-8")
        response = client.post(
            "/api/v1/github/webhooks",
            content=body,
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Event": "push",
                "X-GitHub-Delivery": delivery_id,
                "X-Hub-Signature-256": _sign_body(secret, body),
            },
        )
        assert response.status_code == 200, response.text
        return response.json()

    first = post_push("delivery-a-1", installation=111, owner="acme-a")
    assert first["status"] == "processed"
    assert len(
        client.get(f"/api/v1/organizations/{org_a['id']}/github/scans", headers=headers_a).json()
    ) == 1
    assert (
        client.get(f"/api/v1/organizations/{org_b['id']}/github/scans", headers=headers_b).json()
        == []
    )
    assert len(
        client.get(f"/api/v1/organizations/{org_a['id']}/github/webhooks", headers=headers_a).json()
    ) == 1
    assert (
        client.get(f"/api/v1/organizations/{org_b['id']}/github/webhooks", headers=headers_b).json()
        == []
    )

    second = post_push("delivery-b-1", installation=None, owner="acme-b")
    assert second["status"] == "processed"
    assert len(
        client.get(f"/api/v1/organizations/{org_b['id']}/github/scans", headers=headers_b).json()
    ) == 1
    assert len(
        client.get(f"/api/v1/organizations/{org_a['id']}/github/scans", headers=headers_a).json()
    ) == 1


def test_reconnect_repository_reuses_existing_asset(client: TestClient) -> None:
    _owner, headers, _ = register_and_login(client, email="assets@acme.io")
    org = create_organization(client, headers, name="Asset Reuse Org")
    org_id = org["id"]

    connected = client.post(
        f"/api/v1/organizations/{org_id}/github/repositories",
        json={"full_name": "acme/reused-service"},
        headers=headers,
    )
    assert connected.status_code == 201, connected.text
    repo = connected.json()
    asset_id = repo["asset_id"]
    assert asset_id is not None

    assets = client.get(f"/api/v1/organizations/{org_id}/assets", headers=headers)
    assert assets.status_code == 200
    assert len(assets.json()) == 1
    assert assets.json()[0]["status"] == "pending_connection"

    disconnected = client.delete(
        f"/api/v1/organizations/{org_id}/github/repositories/{repo['id']}",
        headers=headers,
    )
    assert disconnected.status_code == 204
    assets_after_disconnect = client.get(
        f"/api/v1/organizations/{org_id}/assets", headers=headers
    ).json()
    assert len(assets_after_disconnect) == 1
    assert assets_after_disconnect[0]["id"] == asset_id
    assert assets_after_disconnect[0]["status"] == "inactive"

    reconnected = client.post(
        f"/api/v1/organizations/{org_id}/github/repositories",
        json={"full_name": "Acme/Reused-Service"},
        headers=headers,
    )
    assert reconnected.status_code == 201, reconnected.text
    assert reconnected.json()["asset_id"] == asset_id
    assets_after_reconnect = client.get(
        f"/api/v1/organizations/{org_id}/assets", headers=headers
    ).json()
    assert len(assets_after_reconnect) == 1
    assert assets_after_reconnect[0]["id"] == asset_id
    assert assets_after_reconnect[0]["status"] == "pending_connection"


def test_policy_evaluation_survives_malformed_config_values(client: TestClient) -> None:
    _owner, headers, _ = register_and_login(client, email="policy@acme.io")
    org = create_organization(client, headers, name="Policy Org")

    with SessionLocal() as db:
        org_row = db.scalar(
            select(Organization).where(Organization.uuid == uuid.UUID(org["id"]))
        )
        assert org_row is not None
        db.query(SecurityPolicy).filter(
            SecurityPolicy.organization_id == org_row.id
        ).delete()
        policy_specs = [
            (
                "Malformed secrets threshold",
                PolicyType.PR_SECRET_BLOCK,
                PolicyEnforcementMode.BLOCK,
                {"max_open_secrets": "not-a-number"},
            ),
            (
                "Missing critical threshold",
                PolicyType.CRITICAL_VULN_ALERT,
                PolicyEnforcementMode.ALERT,
                {"max_critical_vulns": None},
            ),
            (
                "Boolean db threshold",
                PolicyType.DB_ANOMALY_ALERT,
                PolicyEnforcementMode.ALERT,
                {"max_open_db_events": True},
            ),
            (
                "Non-dict threshold",
                PolicyType.ALERT_THRESHOLD,
                PolicyEnforcementMode.ALERT,
                ["malformed"],
            ),
        ]
        for name, policy_type, enforcement_mode, config in policy_specs:
            db.add(
                SecurityPolicy(
                    organization_id=org_row.id,
                    name=name,
                    policy_type=policy_type,
                    enabled=True,
                    enforcement_mode=enforcement_mode,
                    config_json=config,
                    integrity_hash=policy_integrity_hash(
                        name=name,
                        policy_type=policy_type.value,
                        enabled=True,
                        enforcement_mode=enforcement_mode.value,
                        config_json=config,
                    ),
                )
            )
        db.commit()

        results = evaluate_policies(db, org_row.id)

    assert len(results) == 4
    assert all(result["status"] == "compliant" for result in results)


def test_agent_queue_and_nested_sanitizer_round_trip(tmp_path: Path) -> None:
    spool = tmp_path / "pending_findings.jsonl"
    queue = LocalRetryQueue(spool)
    queue.enqueue({"batch": 1})
    with spool.open("a", encoding="utf-8") as handle:
        handle.write("{corrupt json line\n")
    queue.enqueue({"batch": 2})

    assert queue.pending() == [{"batch": 1}, {"batch": 2}]
    queue.replace([{"batch": 2}])
    assert queue.pending() == [{"batch": 2}]
    queue.clear()
    assert queue.pending() == []

    sanitized = sanitize_outbound_finding(
        {
            "title": "Leaked credential",
            "raw_secret": "ghp_shouldNeverLeaveAgent1234567890",
            "metadata": {
                "source_code": "print('never')",
                "password": "hunter2",
                "snippet": "token = 'ghp_nestedSecretValue1234567890'",
                "items": [{"private_key": "-----BEGIN PRIVATE KEY-----"}],
            },
        }
    )
    serialized = json.dumps(sanitized)
    assert "raw_secret" not in sanitized
    assert "source_code" not in sanitized["metadata"]
    assert "password" not in sanitized["metadata"]
    assert "private_key" not in sanitized["metadata"]["items"][0]
    assert "ghp_nestedSecretValue1234567890" not in serialized
    assert "[REDACTED_LOCAL_SECRET]" in serialized
    assert sanitize_outbound_finding("not-a-dict") == {}


def test_agent_ship_findings_retries_failed_batch_without_losing_queue(tmp_path: Path) -> None:
    statuses = [200, 503, 200, 200]
    sent_bodies: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent_bodies.append(json.loads(request.content.decode("utf-8")))
        status_code = statuses.pop(0)
        if status_code == 200:
            return httpx.Response(200, json={"accepted": True, "received": 1})
        return httpx.Response(503, json={"detail": "control plane unavailable"})

    agent = CustomerSecurityAgent(
        control_plane_url="https://control.example",
        state_dir=tmp_path,
        agent_name="retry-test",
        transport=httpx.MockTransport(handler),
    )
    agent.agent_key = "agent-key"
    agent.queue.enqueue(
        {"repository_full_name": "acme/repo", "findings": [{"title": "spooled-one"}]}
    )
    agent.queue.enqueue(
        {"repository_full_name": "acme/repo", "findings": [{"title": "spooled-two"}]}
    )

    failed = agent.ship_findings([])
    assert failed["accepted"] is False
    assert failed["spooled"] is True
    assert len(sent_bodies) == 2
    assert agent.queue.pending() == [
        {"repository_full_name": "acme/repo", "findings": [{"title": "spooled-two"}]}
    ]

    retried = agent.ship_findings(
        [
            {
                "title": "fresh finding",
                "raw_secret": "ghp_freshSecretValue1234567890",
                "details": {"source_code": "secret code", "snippet": "ghp_nested1234567890abcdef"},
            }
        ],
        repository_full_name="acme/other",
    )
    assert retried == {"accepted": True, "received": 1}
    assert agent.queue.pending() == []
    assert len(sent_bodies) == 4
    assert sent_bodies[2]["findings"][0]["title"] == "spooled-two"
    fresh = json.dumps(sent_bodies[3])
    assert "raw_secret" not in fresh
    assert "source_code" not in fresh
    assert "ghp_freshSecretValue1234567890" not in fresh
    assert "ghp_nested1234567890abcdef" not in fresh
