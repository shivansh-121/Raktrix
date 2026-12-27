"""Phase 3 database monitoring, credential hygiene, and threat detection tests."""

from fastapi.testclient import TestClient

from tests.conftest import create_organization, register_and_login


def test_database_connection_rejects_raw_passwords(client: TestClient) -> None:
    _owner, headers, _ = register_and_login(client, email="dbadmin@acme.io")
    org = create_organization(client, headers, name="DB Guard Corp")
    org_id = org["id"]

    # Reject raw password in credential_ref
    rejected = client.post(
        f"/api/v1/organizations/{org_id}/databases",
        json={
            "name": "Prod PG",
            "engine": "postgresql",
            "host": "db.internal",
            "port": 5432,
            "database_name": "app_prod",
            "readonly_username": "raktrix_ro",
            "credential_ref": "postgresql://raktrix:supersecret@db.internal:5432/app",
        },
        headers=headers,
    )
    assert rejected.status_code == 422


def test_database_probe_and_deterministic_threat_ingestion(client: TestClient) -> None:
    _owner, headers, _ = register_and_login(client, email="pgsec@acme.io")
    _outsider, outsider_headers, _ = register_and_login(client, email="intruder@other.io")

    org = create_organization(client, headers, name="PG Sec Ops")
    org_id = org["id"]

    created = client.post(
        f"/api/v1/organizations/{org_id}/databases",
        json={
            "name": "Customer Ledger PG",
            "engine": "postgresql",
            "host": "pg-ledger.internal",
            "port": 5432,
            "database_name": "ledger",
            "readonly_username": "raktrix_ro",
            "credential_ref": "env:UNSET_TEST_PG_DSN",
            "monitoring_mode": "control_plane_probe",
        },
        headers=headers,
    )
    assert created.status_code == 201, created.text
    db_id = created.json()["id"]
    assert created.json()["status"] == "awaiting_credentials"

    # Honest probe when env var isn't configured
    probed = client.post(
        f"/api/v1/organizations/{org_id}/databases/{db_id}/probe",
        headers=headers,
    )
    assert probed.status_code == 200
    assert probed.json()["status"] == "awaiting_credentials"
    assert probed.json()["health_summary_json"]["status"] == "awaiting_credentials"

    # Ingest real audit events -> triggers SQLi, privilege escalation, bulk export, auth failure
    ingest = client.post(
        f"/api/v1/organizations/{org_id}/databases/{db_id}/events/ingest",
        json={
            "events": [
                {
                    "event_kind": "query",
                    "query_text": "SELECT * FROM users WHERE id = 1 OR 1=1 UNION SELECT password FROM pg_shadow",
                    "db_user": "app_ro",
                    "client_ip": "10.0.1.44",
                    "rows_returned": 25,
                },
                {
                    "event_kind": "query",
                    "query_text": "ALTER ROLE app_user WITH SUPERUSER;",
                    "db_user": "ci_migrator",
                    "client_ip": "10.0.1.12",
                },
                {
                    "event_kind": "query",
                    "query_text": "SELECT * FROM invoices",
                    "db_user": "bi_export",
                    "rows_returned": 120000,
                },
                {
                    "event_kind": "auth_failure",
                    "db_user": "postgres",
                    "client_ip": "203.0.113.99",
                    "failed_attempts": 12,
                    "sqlstate": "28P01",
                },
            ]
        },
        headers=headers,
    )
    assert ingest.status_code == 201, ingest.text
    assert ingest.json()["detections_created"] == 4

    events = client.get(
        f"/api/v1/organizations/{org_id}/databases/events",
        headers=headers,
    )
    assert events.status_code == 200
    event_types = {e["event_type"] for e in events.json()}
    assert {
        "db.query.sqli_indicator",
        "db.privilege.escalation",
        "db.query.bulk_export",
        "db.auth.failed",
    }.issubset(event_types)

    first_event_id = events.json()[0]["id"]
    triage = client.patch(
        f"/api/v1/organizations/{org_id}/security-events/{first_event_id}",
        json={"investigation_status": "investigating"},
        headers=headers,
    )
    assert triage.status_code == 200
    assert triage.json()["investigation_status"] == "investigating"

    # Cross-tenant outsider blocked
    assert (
        client.get(
            f"/api/v1/organizations/{org_id}/databases/events",
            headers=outsider_headers,
        ).status_code
        == 403
    )
