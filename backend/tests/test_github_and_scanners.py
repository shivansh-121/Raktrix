"""Phase 2 GitHub App, webhook HMAC/dedup, Semgrep scanner, and vulnerability tests."""

import hashlib
import hmac
import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import settings
from app.scanners.runner import redact_secret_value
from tests.conftest import create_organization, register_and_login


def test_secret_redaction_never_exposes_full_secret() -> None:
    raw = "ghp_superSecretTokenValue1234567890"
    masked = redact_secret_value(raw)
    assert raw not in masked
    assert "[REDACTED]" in masked


def test_github_status_repository_and_real_semgrep_scan(
    client: TestClient,
    tmp_path: Path,
    monkeypatch,
) -> None:
    _owner, owner_headers, _ = register_and_login(client, email="appsec@acme.io")
    _outsider, outsider_headers, _ = register_and_login(client, email="other@else.io")

    org = create_organization(client, owner_headers, name="Acme AppSec")
    print("FULL ORGANIZATION JSON:", org)
    org_id = org["id"]

    status_resp = client.get(f"/api/v1/organizations/{org_id}/github/status", headers=owner_headers)
    print("GITHUB STATUS RESPONSE:", status_resp.json())
    assert status_resp.status_code == 200
    assert status_resp.json()["github_app_configured"] is False

    # Configure least-privilege GitHub App installation metadata (never a PAT)
    inst = client.post(
        f"/api/v1/organizations/{org_id}/github/integrations",
        json={"account_login": "acme-org", "external_installation_id": "123456"},
        headers=owner_headers,
    )
    assert inst.status_code == 201
    assert inst.json()["status"] == "awaiting_configuration"
    assert inst.json()["permissions_json"]["contents"] == "read"

    monkeypatch.setattr(settings, "REPOSITORY_ROOT", str(tmp_path))
    repo_dir = tmp_path / "acme-org" / "billing-api"
    repo_dir.mkdir(parents=True)

    # Write a vulnerable Python file in a contained repository to exercise real Semgrep scanning
    vuln_file = repo_dir / "unsafe_db.py"
    vuln_file.write_text(
        "import subprocess\n"
        "def run_user_cmd(cmd):\n"
        "    return subprocess.run(cmd, shell=True)\n"
        "def fetch_row(cursor, user_id):\n"
        "    cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')\n",
        encoding="utf-8",
    )

    repo = client.post(
        f"/api/v1/organizations/{org_id}/github/repositories",
        json={
            "full_name": "https://github.com/acme-org/billing-api.git",
            "default_branch": "main",
            "local_path": "acme-org/billing-api",
            "is_private": True,
        },
        headers=owner_headers,
    )
    assert repo.status_code == 201, repo.text
    assert repo.json()["full_name"] == "acme-org/billing-api"
    repo_id = repo.json()["id"]

    escape_attempt = client.post(
        f"/api/v1/organizations/{org_id}/github/repositories",
        json={
            "full_name": "acme-org/escape-attempt",
            "local_path": str(tmp_path),
        },
        headers=owner_headers,
    )
    assert escape_attempt.status_code == 400
    assert "relative path" in escape_attempt.json()["detail"]

    # Trigger scan
    scan = client.post(
        f"/api/v1/organizations/{org_id}/github/repositories/{repo_id}/scan",
        json={"pr_number": 42, "branch": "feat/payments"},
        headers=owner_headers,
    )
    assert scan.status_code == 201, scan.text
    scan_data = scan.json()
    scanners = scan_data["scanners_executed_json"]
    assert set(scanners.keys()) == {"gitleaks", "semgrep", "trivy"}

    # Verify Semgrep executed for real when installed on host
    if scanners["semgrep"] == "completed":
        assert scan_data["findings_count"] >= 2
        vulns = client.get(
            f"/api/v1/organizations/{org_id}/vulnerabilities",
            headers=owner_headers,
        )
        assert vulns.status_code == 200
        vuln_list = vulns.json()
        assert len(vuln_list) >= 2
        first_vuln_id = vuln_list[0]["id"]

        # Analyze & update status
        analysis = client.post(
            f"/api/v1/organizations/{org_id}/vulnerabilities/{first_vuln_id}/analyze",
            headers=owner_headers,
        )
        assert analysis.status_code == 200
        assert analysis.json()["requires_developer_approval"] is True

        patched = client.patch(
            f"/api/v1/organizations/{org_id}/vulnerabilities/{first_vuln_id}",
            json={"status": "resolved"},
            headers=owner_headers,
        )
        assert patched.status_code == 200
        assert patched.json()["status"] == "resolved"

    # Cross-tenant outsider cannot read repositories or vulnerabilities
    assert (
        client.get(f"/api/v1/organizations/{org_id}/github/repositories", headers=outsider_headers).status_code
        == 403
    )
    assert (
        client.get(f"/api/v1/organizations/{org_id}/vulnerabilities", headers=outsider_headers).status_code
        == 403
    )


def test_github_webhook_hmac_verification_and_deduplication(
    client: TestClient,
    monkeypatch,
) -> None:
    _owner, owner_headers, _ = register_and_login(client, email="webhooks@acme.io")
    org = create_organization(client, owner_headers, name="Webhook Org")
    org_id = org["id"]

    client.post(
        f"/api/v1/organizations/{org_id}/github/repositories",
        json={"full_name": "acme-org/web-portal"},
        headers=owner_headers,
    )

    secret = "whsec_test_super_secret_hmac_key"
    monkeypatch.setattr(settings, "GITHUB_WEBHOOK_SECRET", secret)

    body = json.dumps(
        {
            "action": "opened",
            "number": 7,
            "repository": {"full_name": "acme-org/web-portal"},
            "pull_request": {
                "number": 7,
                "head": {"sha": "abc1234", "ref": "feat/auth"},
            },
            "sender": {"login": "octocat"},
        }
    ).encode("utf-8")

    # Reject bad signature
    bad = client.post(
        "/api/v1/github/webhooks",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "pull_request",
            "X-GitHub-Delivery": "deliv-1001",
            "X-Hub-Signature-256": "sha256=deadbeef",
        },
    )
    assert bad.status_code == 401

    sig = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    good = client.post(
        "/api/v1/github/webhooks",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "pull_request",
            "X-GitHub-Delivery": "deliv-1001",
            "X-Hub-Signature-256": sig,
        },
    )
    assert good.status_code == 200, good.text
    assert good.json()["status"] == "processed"

    # Replay same delivery ID -> deduplicated
    replay = client.post(
        "/api/v1/github/webhooks",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "pull_request",
            "X-GitHub-Delivery": "deliv-1001",
            "X-Hub-Signature-256": sig,
        },
    )
    assert replay.status_code == 200
    assert replay.json()["status"] == "duplicate_ignored"

    scans = client.get(f"/api/v1/organizations/{org_id}/github/scans", headers=owner_headers)
    assert scans.status_code == 200
    assert len(scans.json()) == 1


def test_github_app_jwt_signing_with_rsa_private_key(monkeypatch) -> None:
    import jwt
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from app.services.github_service import generate_github_app_jwt, github_app_configured

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    monkeypatch.setattr(settings, "GITHUB_APP_ID", "987654")
    monkeypatch.setattr(
        settings,
        "GITHUB_APP_PRIVATE_KEY",
        private_pem.replace("\n", "\\n"),
    )

    assert github_app_configured() is True
    token = generate_github_app_jwt()
    assert token is not None
    claims = jwt.decode(token, public_pem, algorithms=["RS256"], issuer="987654")
    assert claims["iss"] == "987654"
    assert claims["exp"] - claims["iat"] == 600
    assert jwt.get_unverified_header(token)["alg"] == "RS256"
