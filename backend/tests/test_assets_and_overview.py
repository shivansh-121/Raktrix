"""Asset management, overview metrics, secret redaction, and audit log tests."""

from fastapi.testclient import TestClient

from tests.conftest import create_organization, register_and_login


def test_asset_crud_filtering_secret_redaction_and_overview(client: TestClient) -> None:
    _owner, owner_headers, _ = register_and_login(client, email="lead@raktrix.dev")
    dev, dev_headers, _ = register_and_login(client, email="dev@raktrix.dev")
    analyst, analyst_headers, _ = register_and_login(client, email="sec@raktrix.dev")
    viewer, viewer_headers, _ = register_and_login(client, email="view@raktrix.dev")

    org = create_organization(client, owner_headers, name="Raktrix SecOps")
    org_id = org["id"]

    for email, role in (
        (dev["email"], "developer"),
        (analyst["email"], "security_analyst"),
        (viewer["email"], "viewer"),
    ):
        assert (
            client.post(
                f"/api/v1/organizations/{org_id}/members",
                json={"email": email, "role": role},
                headers=owner_headers,
            ).status_code
            == 201
        )

    # Developer can register assets; secret keys in metadata_json are automatically redacted
    repo_asset = client.post(
        f"/api/v1/organizations/{org_id}/assets",
        json={
            "name": "Core Platform Repo",
            "asset_type": "repository",
            "environment": "production",
            "criticality": "critical",
            "status": "active",
            "identifier": "github.com/raktrix/core",
            "metadata_json": {"branch": "main", "api_key": "should-never-persist"},
        },
        headers=dev_headers,
    )
    assert repo_asset.status_code == 201, repo_asset.text
    repo_data = repo_asset.json()
    assert repo_data["metadata_json"]["branch"] == "main"
    assert repo_data["metadata_json"]["api_key"] == "[REDACTED]"

    db_asset = client.post(
        f"/api/v1/organizations/{org_id}/assets",
        json={
            "name": "Primary Customer DB",
            "asset_type": "database",
            "environment": "production",
            "criticality": "high",
            "status": "pending_connection",
            "identifier": "postgres://prod-db.internal:5432/app",
        },
        headers=owner_headers,
    )
    assert db_asset.status_code == 201

    # Viewer and Analyst cannot create assets; Developer cannot delete assets
    assert (
        client.post(
            f"/api/v1/organizations/{org_id}/assets",
            json={
                "name": "Blocked Asset",
                "asset_type": "api",
                "identifier": "https://blocked.local",
            },
            headers=viewer_headers,
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/organizations/{org_id}/assets",
            json={
                "name": "Blocked Asset",
                "asset_type": "api",
                "identifier": "https://blocked.local",
            },
            headers=analyst_headers,
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/v1/organizations/{org_id}/assets/{repo_data['id']}",
            headers=dev_headers,
        ).status_code
        == 403
    )

    # Filter & search
    filtered = client.get(
        f"/api/v1/organizations/{org_id}/assets?asset_type=database&search=Primary",
        headers=viewer_headers,
    )
    assert filtered.status_code == 200
    assert len(filtered.json()) == 1
    assert filtered.json()[0]["name"] == "Primary Customer DB"

    # Update asset
    updated = client.patch(
        f"/api/v1/organizations/{org_id}/assets/{db_asset.json()['id']}",
        json={"status": "active", "criticality": "critical"},
        headers=dev_headers,
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "active"
    assert updated.json()["criticality"] == "critical"

    # Overview returns honest real counts and zero fabricated findings
    overview = client.get(f"/api/v1/organizations/{org_id}/overview", headers=viewer_headers)
    assert overview.status_code == 200, overview.text
    ov = overview.json()
    assert ov["total_assets"] == 2
    assert ov["active_assets"] == 2
    assert ov["critical_vulnerabilities"] == 0
    assert ov["high_vulnerabilities"] == 0
    assert ov["open_incidents"] == 0
    assert ov["last_scan_at"] is None
    assert ov["security_posture_label"] == "Awaiting Initial Scans"

    # Audit logs: Analyst allowed, Developer and Viewer denied
    audit_list = client.get(
        f"/api/v1/organizations/{org_id}/audit-logs",
        headers=analyst_headers,
    )
    assert audit_list.status_code == 200
    assert audit_list.json()["items"]
    audit_log_id = audit_list.json()["items"][0]["id"]
    audit_detail = client.get(
        f"/api/v1/organizations/{org_id}/audit-logs/{audit_log_id}",
        headers=analyst_headers,
    )
    assert audit_detail.status_code == 200
    assert audit_detail.json()["id"] == audit_log_id
    assert "details_json" in audit_detail.json()
    assert (
        client.get(
            f"/api/v1/organizations/{org_id}/audit-logs",
            headers=dev_headers,
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/v1/organizations/{org_id}/audit-logs",
            headers=viewer_headers,
        ).status_code
        == 403
    )

    # Owner deletes asset
    assert (
        client.delete(
            f"/api/v1/organizations/{org_id}/assets/{repo_data['id']}",
            headers=owner_headers,
        ).status_code
        == 204
    )
