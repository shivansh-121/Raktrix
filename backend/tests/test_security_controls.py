"""Security controls, health endpoint, headers, and redaction tests."""

from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.logging import redact_sensitive_data
from app.core.rate_limit import rate_limiter


def test_health_endpoint_and_security_headers(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["database"] == "connected"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"


def test_api_routes_include_no_store_cache_control(client: TestClient) -> None:
    resp = client.get("/api/v1/auth/me")
    assert resp.status_code == 401
    assert resp.headers.get("Cache-Control") == "no-store"


def test_sensitive_data_redaction() -> None:
    payload = {
        "user": "alice@example.com",
        "password": "my-secret-password",
        "nested": [{"api_key": "12345", "region": "us-east-1"}],
        "db_token": "tok_abc",
    }
    redacted = redact_sensitive_data(payload)
    assert redacted["user"] == "alice@example.com"
    assert redacted["password"] == "[REDACTED]"
    assert redacted["nested"][0]["api_key"] == "[REDACTED]"
    assert redacted["nested"][0]["region"] == "us-east-1"
    assert redacted["db_token"] == "[REDACTED]"


def test_auth_rate_limiting_enforces_429(client: TestClient, monkeypatch) -> None:
    rate_limiter.reset()
    monkeypatch.setattr(settings, "AUTH_RATE_LIMIT_PER_MINUTE", 2)

    for _ in range(2):
        res = client.post(
            "/api/v1/auth/login/json",
            json={"email": "nobody@example.com", "password": "InvalidPassword1"},
        )
        assert res.status_code == 401

    limited = client.post(
        "/api/v1/auth/login/json",
        json={"email": "nobody@example.com", "password": "InvalidPassword1"},
    )
    assert limited.status_code == 429
