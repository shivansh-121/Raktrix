"""Phase 7 deterministic security policies, notifications, and live reporting tests."""

from fastapi.testclient import TestClient

from app.database.session import SessionLocal
from app.models import Organization, PushSubscription, SecurityPolicy, Vulnerability
from app.models.vulnerability import (
    VulnerabilityCategory,
    VulnerabilitySeverity,
    VulnerabilityStatus,
)
from tests.conftest import create_organization, enable_mfa_for_test, register_and_login


def test_deterministic_policy_evaluation_notifications_and_reports(client: TestClient) -> None:
    owner, headers, _ = register_and_login(client, email="ciso@acme.io")
    headers = enable_mfa_for_test(owner)
    org = create_organization(client, headers, name="Enterprise Governance")
    org_id = org["id"]

    # Seed baseline deterministic policies
    seeded = client.post(
        f"/api/v1/organizations/{org_id}/policies/defaults",
        headers=headers,
    )
    assert seeded.status_code == 201, seeded.text
    assert len(seeded.json()) == 4

    # Add an open secret exposure vulnerability
    with SessionLocal() as db:
        org_row = db.query(Organization).filter(Organization.name == "Enterprise Governance").one()
        db.add(
            Vulnerability(
                organization_id=org_row.id,
                fingerprint="fp-policy-secret-01",
                title="Hardcoded cloud key in config.py",
                description="Secret exposure detected.",
                category=VulnerabilityCategory.SECRET_EXPOSURE,
                severity=VulnerabilitySeverity.CRITICAL,
                status=VulnerabilityStatus.OPEN,
                scanner_source="gitleaks",
                file_path="config.py",
                line_number=9,
                code_snippet_redacted="AK***[REDACTED]***XY",
            )
        )
        db.commit()

    # Evaluate deterministic policies -> violates PR secret block & critical alert -> generates notifications
    eval_resp = client.post(
        f"/api/v1/organizations/{org_id}/policies/evaluate",
        headers=headers,
    )
    assert eval_resp.status_code == 200, eval_resp.text
    statuses = {r["policy_type"]: r["status"] for r in eval_resp.json()["results"]}
    assert statuses["pr_secret_block"] == "violated"
    assert statuses["critical_vuln_alert"] == "violated"
    assert statuses["db_anomaly_alert"] == "compliant"

    notifs = client.get(
        f"/api/v1/organizations/{org_id}/notifications",
        headers=headers,
    )
    assert notifs.status_code == 200
    notification_items = notifs.json()["items"]
    policy_items = [
        item for item in notification_items if item["source_type"] == "policy_evaluation"
    ]
    audit_items = [
        item for item in notification_items if item["source_type"] == "audit_event"
    ]
    assert notifs.json()["unread_count"] >= 2
    assert len(policy_items) == 2
    assert len(audit_items) >= 3
    first_notif_id = policy_items[0]["id"]

    marked = client.post(
        f"/api/v1/organizations/{org_id}/notifications/{first_notif_id}/read",
        headers=headers,
    )
    assert marked.status_code == 200
    assert marked.json()["is_read"] is True

    # JSON & Markdown reports reflect real DB counts
    report_json = client.get(
        f"/api/v1/organizations/{org_id}/reports/summary",
        headers=headers,
    )
    assert report_json.status_code == 200
    assert report_json.json()["open_vulnerabilities_total"] == 1
    assert report_json.json()["open_vulnerabilities_by_severity"]["critical"] == 1

    report_md = client.get(
        f"/api/v1/organizations/{org_id}/reports/summary?format=markdown",
        headers=headers,
    )
    assert report_md.status_code == 200
    assert "# Raktrix Security Posture Report" in report_md.text
    assert "Block Pull Requests Containing Verified Secrets" in report_md.text


def test_mobile_push_subscription_lifecycle(client: TestClient) -> None:
    _owner, headers, _ = register_and_login(client, email="mobile@acme.io")
    org = create_organization(client, headers, name="Mobile Security")
    org_id = org["id"]

    public_key = client.get("/api/v1/push/vapid-public-key")
    assert public_key.status_code == 200
    assert len(public_key.json()["public_key"]) > 80

    subscription = {
        "endpoint": "https://push.example.test/subscription/one",
        "p256dh": "test-p256dh-key",
        "auth": "test-auth-key",
    }
    subscribed = client.post(
        f"/api/v1/push/organizations/{org_id}/subscriptions",
        headers=headers,
        json=subscription,
    )
    assert subscribed.status_code == 201

    with SessionLocal() as db:
        row = db.query(PushSubscription).filter(
            PushSubscription.endpoint == subscription["endpoint"]
        ).one()
        assert row.p256dh == subscription["p256dh"]

    unsubscribed = client.request(
        "DELETE",
        f"/api/v1/push/organizations/{org_id}/subscriptions",
        headers=headers,
        json={"endpoint": subscription["endpoint"]},
    )
    assert unsubscribed.status_code == 200

    with SessionLocal() as db:
        assert (
            db.query(PushSubscription)
            .filter(PushSubscription.endpoint == subscription["endpoint"])
            .count()
            == 0
        )


def test_audit_event_commit_delivers_phone_push(
    client: TestClient,
    monkeypatch,
) -> None:
    owner, headers, _ = register_and_login(client, email="push-audit@acme.io")
    headers = enable_mfa_for_test(owner)
    org = create_organization(client, headers, name="Push Audit Delivery")
    org_id = org["id"]

    subscribed = client.post(
        f"/api/v1/push/organizations/{org_id}/subscriptions",
        headers=headers,
        json={
            "endpoint": "https://push.example.test/audit-event",
            "p256dh": "test-p256dh-key",
            "auth": "test-auth-key",
        },
    )
    assert subscribed.status_code == 201

    push_calls = []

    def capture_push(**kwargs):
        push_calls.append(kwargs)

    monkeypatch.setattr("app.services.push_delivery.webpush", capture_push)

    created = client.post(
        f"/api/v1/organizations/{org_id}/policies",
        headers=headers,
        json={
            "name": "QA Push Policy",
            "policy_type": "alert_threshold",
            "enabled": True,
            "enforcement_mode": "alert",
            "config_json": {"max_high_and_critical": 5},
        },
    )
    assert created.status_code == 201, created.text
    assert len(push_calls) == 1
    assert push_calls[0]["subscription_info"]["endpoint"].endswith("/audit-event")
    assert '"title": "Audit Event: policy.created"' in push_calls[0]["data"]


def test_policy_integrity_rejects_database_tampering(client: TestClient) -> None:
    owner, headers, _ = register_and_login(client, email="integrity@acme.io")
    headers = enable_mfa_for_test(owner)
    org = create_organization(client, headers, name="Policy Integrity")
    org_id = org["id"]

    created = client.post(
        f"/api/v1/organizations/{org_id}/policies",
        headers=headers,
        json={
            "name": "Integrity Guard",
            "policy_type": "alert_threshold",
            "enforcement_mode": "alert",
            "config_json": {"max_high_and_critical": 5},
        },
    )
    assert created.status_code == 201

    with SessionLocal() as db:
        org_row = db.query(Organization).filter(
            Organization.name == "Policy Integrity"
        ).one()
        policy = db.query(SecurityPolicy).filter(
            SecurityPolicy.organization_id == org_row.id
        ).one()
        policy.config_json = {"max_high_and_critical": 999}
        db.commit()

    evaluated = client.post(
        f"/api/v1/organizations/{org_id}/policies/evaluate",
        headers=headers,
    )
    assert evaluated.status_code == 200
    assert evaluated.json()["results"][0]["status"] == "tampered"
