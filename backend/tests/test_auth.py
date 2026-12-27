"""Authentication, password policy, and refresh token rotation tests."""

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from tests.conftest import register_and_login


def test_default_jwt_secret_is_rejected_in_every_environment() -> None:
    cfg = Settings(
        SECRET_KEY="local-dev-secret-key-replace-before-production-32bytes",
        ENVIRONMENT="development",
    )
    with pytest.raises(RuntimeError, match="Insecure SECRET_KEY"):
        cfg.validate_production_readiness()


def test_weak_password_is_rejected(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": "weak@example.com", "password": "alllowercase"},
    )
    assert resp.status_code == 422


def test_malformed_auth_input_is_rejected(client: TestClient) -> None:
    bad_email = client.post(
        "/api/v1/auth/login/json",
        json={"email": "not-an-email", "password": "SecurePass123"},
    )
    assert bad_email.status_code == 422

    bad_password = client.post(
        "/api/v1/auth/login/json",
        json={"email": "valid@example.com", "password": "SecurePass123\x00"},
    )
    assert bad_password.status_code == 422

    bad_form = client.post(
        "/api/v1/auth/login",
        data={"username": "not-an-email", "password": "SecurePass123"},
    )
    assert bad_form.status_code == 422


def test_register_duplicate_email_and_login_flows(client: TestClient) -> None:
    user, headers, tokens = register_and_login(
        client,
        email="Alice@Example.com",
        full_name="Alice Vance",
    )
    assert user["email"] == "alice@example.com"
    assert "access_token" in tokens
    assert "refresh_token" in tokens

    dup = client.post(
        "/api/v1/auth/register",
        json={"email": "alice@example.com", "password": "SecurePass123"},
    )
    assert dup.status_code == 409

    bad_login = client.post(
        "/api/v1/auth/login",
        data={"username": "alice@example.com", "password": "WrongPassword1"},
    )
    assert bad_login.status_code == 401

    form_login = client.post(
        "/api/v1/auth/login",
        data={"username": "alice@example.com", "password": "SecurePass123"},
    )
    assert form_login.status_code == 200

    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["id"] == user["id"]


def test_refresh_token_cannot_be_used_as_access_token(client: TestClient) -> None:
    _user, _headers, tokens = register_and_login(client, email="tokentype@example.com")
    resp = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {tokens['refresh_token']}"},
    )
    assert resp.status_code == 401


def test_refresh_token_rotation_and_reuse_detection(client: TestClient) -> None:
    _user, _headers, initial_tokens = register_and_login(client, email="rotate@example.com")
    first_refresh = initial_tokens["refresh_token"]

    rotated = client.post("/api/v1/auth/refresh", json={"refresh_token": first_refresh})
    assert rotated.status_code == 200, rotated.text
    second_refresh = rotated.json()["refresh_token"]
    assert second_refresh != first_refresh

    # Replaying the already-rotated token triggers family revocation.
    reused = client.post("/api/v1/auth/refresh", json={"refresh_token": first_refresh})
    assert reused.status_code == 401

    # Even the child token from the compromised family is now revoked.
    child_attempt = client.post("/api/v1/auth/refresh", json={"refresh_token": second_refresh})
    assert child_attempt.status_code == 401


def test_logout_revokes_refresh_token(client: TestClient) -> None:
    _user, headers, tokens = register_and_login(client, email="logout@example.com")
    out = client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": tokens["refresh_token"]},
        headers=headers,
    )
    assert out.status_code == 204

    refresh_after = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert refresh_after.status_code == 401


def test_email_otp_two_factor_login(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _user, headers, _tokens = register_and_login(
        client,
        email="two-factor@example.com",
    )

    enabled = client.patch(
        "/api/v1/auth/2fa",
        headers=headers,
        json={"enabled": True, "password": "SecurePass123"},
    )
    assert enabled.status_code == 200
    assert enabled.json()["two_factor_enabled"] is True

    sent_codes = []

    def capture_email(recipient: str, code: str) -> None:
        sent_codes.append((recipient, code))

    monkeypatch.setattr("app.api.routes.auth.send_email_otp", capture_email)

    challenge = client.post(
        "/api/v1/auth/login/json",
        json={"email": "two-factor@example.com", "password": "SecurePass123"},
    )
    assert challenge.status_code == 200
    assert challenge.json()["requires_2fa"] is True
    assert sent_codes[0][0] == "two-factor@example.com"

    invalid = client.post(
        "/api/v1/auth/login/verify-otp",
        json={"challenge_id": challenge.json()["challenge_id"], "code": "000000"},
    )
    assert invalid.status_code == 401

    verified = client.post(
        "/api/v1/auth/login/verify-otp",
        json={
            "challenge_id": challenge.json()["challenge_id"],
            "code": sent_codes[0][1],
        },
    )
    assert verified.status_code == 200
    assert "access_token" in verified.json()
    assert "refresh_token" in verified.json()
