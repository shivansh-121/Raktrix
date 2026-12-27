"""Multi-tenant RBAC, membership lifecycle, and cross-tenant isolation tests."""

from fastapi.testclient import TestClient

from tests.conftest import create_organization, register_and_login


def test_organization_rbac_five_roles_and_last_owner_guard(client: TestClient) -> None:
    owner, owner_headers, _ = register_and_login(client, email="owner@acme.io")
    admin, admin_headers, _ = register_and_login(client, email="admin@acme.io")
    dev, dev_headers, _ = register_and_login(client, email="dev@acme.io")
    analyst, analyst_headers, _ = register_and_login(client, email="analyst@acme.io")
    viewer, viewer_headers, _ = register_and_login(client, email="viewer@acme.io")

    org = create_organization(client, owner_headers, name="Acme CyberSec")
    org_id = org["id"]
    assert org["slug"] == "acme-cybersec"
    assert org["role"] == "owner"

    # Duplicate slug rejected
    dup = client.post(
        "/api/v1/organizations",
        json={"name": "Acme CyberSec"},
        headers=owner_headers,
    )
    assert dup.status_code == 409

    for email, role in (
        (admin["email"], "admin"),
        (dev["email"], "developer"),
        (analyst["email"], "security_analyst"),
        (viewer["email"], "viewer"),
    ):
        add = client.post(
            f"/api/v1/organizations/{org_id}/members",
            json={"email": email, "role": role},
            headers=owner_headers,
        )
        assert add.status_code == 201, add.text
        assert add.json()["role"] == role

    # Admin cannot promote or add an owner
    outsider, _, _ = register_and_login(client, email="outsider@acme.io")
    admin_add_owner = client.post(
        f"/api/v1/organizations/{org_id}/members",
        json={"email": outsider["email"], "role": "owner"},
        headers=admin_headers,
    )
    assert admin_add_owner.status_code == 403

    # Developer, Analyst, and Viewer cannot update org metadata
    for non_admin_headers in (dev_headers, analyst_headers, viewer_headers):
        res = client.patch(
            f"/api/v1/organizations/{org_id}",
            json={"description": "Unauthorized edit"},
            headers=non_admin_headers,
        )
        assert res.status_code == 403

    # Last owner cannot demote or remove self
    demote_self = client.patch(
        f"/api/v1/organizations/{org_id}/members/{owner['id']}",
        json={"role": "admin"},
        headers=owner_headers,
    )
    assert demote_self.status_code == 400

    remove_self = client.delete(
        f"/api/v1/organizations/{org_id}/members/{owner['id']}",
        headers=owner_headers,
    )
    assert remove_self.status_code == 400

    # Admin cannot remove another admin or owner, but can remove viewer
    admin_rm_owner = client.delete(
        f"/api/v1/organizations/{org_id}/members/{owner['id']}",
        headers=admin_headers,
    )
    assert admin_rm_owner.status_code == 403

    admin_rm_viewer = client.delete(
        f"/api/v1/organizations/{org_id}/members/{viewer['id']}",
        headers=admin_headers,
    )
    assert admin_rm_viewer.status_code == 204


def test_cross_tenant_isolation_denies_and_audits(client: TestClient) -> None:
    _alice, alice_headers, _ = register_and_login(client, email="alice@tenant-a.io")
    _bob, bob_headers, _ = register_and_login(client, email="bob@tenant-b.io")

    org_a = create_organization(client, alice_headers, name="Tenant Alpha")
    org_b = create_organization(client, bob_headers, name="Tenant Beta")

    # Bob tries to access Tenant Alpha directly
    assert client.get(f"/api/v1/organizations/{org_a['id']}", headers=bob_headers).status_code == 403
    assert (
        client.get(f"/api/v1/organizations/{org_a['id']}/members", headers=bob_headers).status_code
        == 403
    )
    assert (
        client.get(f"/api/v1/organizations/{org_a['id']}/assets", headers=bob_headers).status_code
        == 403
    )
    assert (
        client.get(f"/api/v1/organizations/{org_a['id']}/overview", headers=bob_headers).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/v1/organizations/{org_a['id']}/audit-logs", headers=bob_headers
        ).status_code
        == 403
    )

    # Create asset in Tenant Alpha; Bob cannot fetch it even via Tenant Beta's org_id
    asset_resp = client.post(
        f"/api/v1/organizations/{org_a['id']}/assets",
        json={
            "name": "Alpha Core API",
            "asset_type": "api",
            "environment": "production",
            "criticality": "critical",
            "status": "active",
            "identifier": "https://api.alpha.internal",
        },
        headers=alice_headers,
    )
    assert asset_resp.status_code == 201
    alpha_asset_id = asset_resp.json()["id"]

    cross_asset = client.get(
        f"/api/v1/organizations/{org_b['id']}/assets/{alpha_asset_id}",
        headers=bob_headers,
    )
    assert cross_asset.status_code == 404

    # Alice can see denied cross-tenant audit entries recorded for Tenant Alpha
    logs = client.get(
        f"/api/v1/organizations/{org_a['id']}/audit-logs?status=denied",
        headers=alice_headers,
    )
    assert logs.status_code == 200
    assert logs.json()["total"] >= 1
    assert any(item["action"] == "tenant.access.denied" for item in logs.json()["items"])
