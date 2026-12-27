"""Phase 4 backend security SDK middleware, SSRF guard, and API telemetry tests."""

import socket
from types import SimpleNamespace

import httpx
from fastapi import FastAPI, HTTPException, Response
from fastapi.testclient import TestClient

from raktrix_sdk import RaktrixSecurityMiddleware
from app.services import api_security
from tests.conftest import create_organization, register_and_login


def test_sdk_middleware_detects_probing_and_injection_and_ships_telemetry(
    client: TestClient,
) -> None:
    _owner, headers, _ = register_and_login(client, email="apisec@acme.io")
    org = create_organization(client, headers, name="API Guard Org")
    org_id = org["id"]

    reg = client.post(
        f"/api/v1/organizations/{org_id}/api-services",
        json={
            "name": "Orders API",
            "base_url": "https://orders.example.com",
            "environment": "production",
            "framework": "fastapi",
        },
        headers=headers,
    )
    assert reg.status_code == 201, reg.text
    created = reg.json()
    ingest_key = created["ingest_key"]
    assert ingest_key.startswith("rk_api_")

    # Invalid telemetry key is rejected
    bad_ingest = client.post(
        "/api/v1/api-security/telemetry/ingest",
        headers={"X-Raktrix-Ingest-Key": "rk_api_invalid"},
        json={"request_count": 1, "auth_failures": 0, "indicators": []},
    )
    assert bad_ingest.status_code == 401

    # Build a real customer FastAPI app wrapped with RaktrixSecurityMiddleware
    # forwarding telemetry directly into the Raktrix TestClient.
    captured_batches: list[dict] = []

    def forward_to_control_plane(payload: dict) -> None:
        captured_batches.append(payload)
        res = client.post(
            "/api/v1/api-security/telemetry/ingest",
            headers={"X-Raktrix-Ingest-Key": ingest_key},
            json=payload,
        )
        assert res.status_code == 202, res.text

    customer_app = FastAPI()
    customer_app.add_middleware(
        RaktrixSecurityMiddleware,
        on_telemetry=forward_to_control_plane,
        auth_failure_threshold=2,
        probing_404_threshold=3,
    )

    @customer_app.get("/items")
    def list_items(response: Response):
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Access-Control-Allow-Credentials"] = "true"
        return {"ok": True}

    @customer_app.get("/admin")
    def admin_only():
        raise HTTPException(status_code=401, detail="Unauthorized")

    customer_client = TestClient(customer_app)
    assert customer_client.get("/items?q=1 UNION SELECT password").status_code == 200
    assert customer_client.get("/admin").status_code == 401
    assert customer_client.get("/admin").status_code == 401

    assert len(captured_batches) >= 2

    events = client.get(
        f"/api/v1/organizations/{org_id}/api-services/events",
        headers=headers,
    )
    assert events.status_code == 200
    event_types = {e["event_type"] for e in events.json()}
    assert "api.injection_indicator" in event_types
    assert "api.insecure_cors_wildcard_credentials" in event_types
    assert "api.auth_failure_burst" in event_types


def test_ssrf_guard_blocks_loopback_and_metadata_targets(client: TestClient) -> None:
    _owner, headers, _ = register_and_login(client, email="ssrf@acme.io")
    org = create_organization(client, headers, name="SSRF Shield Org")
    org_id = org["id"]

    reg = client.post(
        f"/api/v1/organizations/{org_id}/api-services",
        json={
            "name": "Metadata Probe Target",
            "base_url": "http://127.0.0.1:8000",
            "environment": "staging",
            "framework": "fastapi",
        },
        headers=headers,
    )
    assert reg.status_code == 201
    svc_id = reg.json()["id"]

    audit = client.post(
        f"/api/v1/organizations/{org_id}/api-services/{svc_id}/audit-headers",
        headers=headers,
    )
    assert audit.status_code == 200
    assert audit.json()["security_posture_json"]["status"] == "blocked_by_ssrf_guard"


def test_ssrf_guard_pins_dns_result_for_the_request(monkeypatch) -> None:
    resolution_calls = 0

    def fake_getaddrinfo(host: str, port: int, *, type: int):
        nonlocal resolution_calls
        resolution_calls += 1
        assert host == "example.com"
        assert type == socket.SOCK_STREAM
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("93.184.216.34", port),
            )
        ]

    class FakeClient:
        def __init__(self, *, transport, trust_env):
            assert trust_env is False
            backend = transport._pool._network_backend
            assert backend._host_to_ip == {"example.com": "93.184.216.34"}

        def __enter__(self):
            return self

        def __exit__(self, _exc_type, _exc, _traceback):
            return False

        def get(self, url, *, timeout, follow_redirects):
            assert url == "https://example.com"
            assert timeout == 4.0
            assert follow_redirects is False
            return httpx.Response(200, headers={})

    monkeypatch.setattr(api_security.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(api_security.httpx, "Client", FakeClient)

    service = SimpleNamespace(
        base_url="https://example.com",
        security_posture_json=None,
    )
    posture = api_security.audit_backend_service_headers(service)

    assert resolution_calls == 1
    assert posture["status"] == "audited"
