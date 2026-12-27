"""Security hardening tests: evaluation, input validation, MFA gates, OTP, IP trust, headers."""

import uuid

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from app.core.config import settings
from app.core.client_ip import resolve_client_ip
from app.database.session import SessionLocal
from app.models import AuditLog, Organization, SecurityPolicy, User
from tests.conftest import create_organization, enable_mfa_for_test, register_and_login


def _make_request(peer: str, forwarded_for: str | None = None) -> Request:
    headers = []
    if forwarded_for is not None:
        headers.append((b"x-forwarded-for", forwarded_for.encode("utf-8")))
    return Request(
        {
            "type": "http",
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/",
            "raw_path": b"/",
            "query_string": b"",
            "root_path": "",
            "headers": headers,
            "client": (peer, 12345),
            "server": ("testserver", 80),
        }
    )


def test_password_evaluation_endpoint_scores_without_storing(client: TestClient) -> None:
    weak = client.post(
        "/api/v1/auth/evaluate-password",
        json={"password": "password"},
    )
    assert weak.status_code == 200, weak.text
    weak_body = weak.json()
    assert weak_body["acceptable"] is False
    assert weak_body["is_common"] is True
    assert weak_body["label"] == "weak"
    assert weak_body["score"] <= 1
    assert weak_body["suggestions"]

    strong = client.post(
        "/api/v1/auth/evaluate-password",
        json={"password": "Correct-Horse9!Battery"},
    )
    assert strong.status_code == 200
    strong_body = strong.json()
    assert strong_body["acceptable"] is True
    assert strong_body["score"] == strong_body["max_score"] == 5
    assert strong_body["label"] == "strong"
    assert strong_body["suggestions"] == []

    rejected = client.post(
        "/api/v1/auth/evaluate-password",
        json={"password": "ValidPass1\x00"},
    )
    assert rejected.status_code == 422


def test_formatted_data_is_rejected_in_authentication_inputs(client: TestClient) -> None:
    for payload in (
        {
            "email": "clean@example.com",
            "password": "SecurePass123",
            "full_name": "<script>alert(1)</script>",
        },
        {
            "email": "clean@example.com",
            "password": "SecurePass123",
            "full_name": "{{7*7}}",
        },
        {
            "email": "attacker@example.com' OR '1'='1",
            "password": "SecurePass123",
        },
    ):
        resp = client.post("/api/v1/auth/register", json=payload)
        assert resp.status_code == 422, payload

    login_xss = client.post(
        "/api/v1/auth/login/json",
        json={"email": "<b>x</b>@example.com", "password": "SecurePass123"},
    )
    assert login_xss.status_code == 422

    # Plain human names remain valid and are trimmed.
    ok = client.post(
        "/api/v1/auth/register",
        json={
            "email": "clean-name@example.com",
            "password": "SecurePass123",
            "full_name": "  Ada Lovelace  ",
        },
    )
    assert ok.status_code == 201
    assert ok.json()["full_name"] == "Ada Lovelace"


def test_policy_mutations_require_mfa_verified_session(client: TestClient) -> None:
    owner, headers, _tokens = register_and_login(client, email="mfa-gate@acme.io")
    org = create_organization(client, headers, name="MFA Gate Org")
    org_id = org["id"]
    policy_payload = {
        "name": "Gate Check",
        "policy_type": "alert_threshold",
        "enforcement_mode": "alert",
        "config_json": {"max_high_and_critical": 3},
    }

    # No 2FA enabled -> denied
    denied = client.post(
        f"/api/v1/organizations/{org_id}/policies",
        headers=headers,
        json=policy_payload,
    )
    assert denied.status_code == 403
    assert "two-factor" in denied.json()["detail"].lower()

    # 2FA enabled, but this access token never completed the OTP step -> denied
    with SessionLocal() as db:
        db.query(User).filter(User.uuid == uuid.UUID(owner["id"])).update(
            {"two_factor_enabled": True}
        )
        db.commit()
    stale = client.post(
        f"/api/v1/organizations/{org_id}/policies",
        headers=headers,
        json=policy_payload,
    )
    assert stale.status_code == 403
    assert "fresh two-factor" in stale.json()["detail"].lower()

    # MFA-verified token -> allowed
    mfa_headers = enable_mfa_for_test(owner)
    allowed = client.post(
        f"/api/v1/organizations/{org_id}/policies",
        headers=mfa_headers,
        json=policy_payload,
    )
    assert allowed.status_code == 201, allowed.text

    # Tampering with the stored rule blocks edits and flags the policy
    with SessionLocal() as db:
        org_row = db.query(Organization).filter(Organization.name == "MFA Gate Org").one()
        policy = db.query(SecurityPolicy).filter(
            SecurityPolicy.organization_id == org_row.id
        ).one()
        policy.config_json = {"max_high_and_critical": 9999}
        db.commit()

    listed = client.get(f"/api/v1/organizations/{org_id}/policies", headers=mfa_headers)
    assert listed.status_code == 200
    assert listed.json()[0]["integrity_verified"] is False

    blocked_update = client.patch(
        f"/api/v1/organizations/{org_id}/policies/{allowed.json()['id']}",
        headers=mfa_headers,
        json={"enabled": False},
    )
    assert blocked_update.status_code == 409
    assert "integrity" in blocked_update.json()["detail"].lower()

    with SessionLocal() as db:
        violation = (
            db.query(AuditLog)
            .filter(AuditLog.action == "policy.integrity_violation")
            .one_or_none()
        )
        assert violation is not None
        assert violation.status.value == "denied"


def test_policy_schema_rejects_formatted_or_nested_config(client: TestClient) -> None:
    owner, _headers, _ = register_and_login(client, email="schema@acme.io")
    headers = enable_mfa_for_test(owner)
    org = create_organization(client, headers, name="Schema Org")
    org_id = org["id"]

    bad_name = client.post(
        f"/api/v1/organizations/{org_id}/policies",
        headers=headers,
        json={
            "name": "<img src=x onerror=alert(1)>",
            "policy_type": "alert_threshold",
            "config_json": {"max_high_and_critical": 5},
        },
    )
    assert bad_name.status_code == 422

    nested_config = client.post(
        f"/api/v1/organizations/{org_id}/policies",
        headers=headers,
        json={
            "name": "Nested Config",
            "policy_type": "alert_threshold",
            "config_json": {"max_high_and_critical": {"nested": 1}},
        },
    )
    assert nested_config.status_code == 422


@pytest.mark.parametrize("scenario", ["spoofed", "trusted-chain", "all-trusted", "malformed"])
def test_client_ip_resolution_resists_forwarded_header_spoofing(
    monkeypatch: pytest.MonkeyPatch,
    scenario: str,
) -> None:
    monkeypatch.setattr(settings, "TRUSTED_PROXY_CIDRS", ["10.0.0.0/8"])

    if scenario == "spoofed":
        # Untrusted direct peer: X-Forwarded-For must be ignored entirely.
        assert resolve_client_ip(_make_request("203.0.113.9", "198.51.100.1")) == "203.0.113.9"
    elif scenario == "trusted-chain":
        # Trusted proxy chain: nearest untrusted hop wins, spoofed left entries ignored.
        request = _make_request("10.0.0.5", "1.2.3.4, 198.51.100.7, 10.0.0.9")
        assert resolve_client_ip(request) == "198.51.100.7"
    elif scenario == "all-trusted":
        request = _make_request("10.0.0.5", "10.0.0.7, 10.0.0.8")
        assert resolve_client_ip(request) == "10.0.0.5"
    else:
        request = _make_request("10.0.0.5", "not-an-ip, 198.51.100.20")
        assert resolve_client_ip(request) == "198.51.100.20"

    # With proxy trust disabled by default, forwarded headers are never trusted.
    monkeypatch.setattr(settings, "TRUSTED_PROXY_CIDRS", [])
    assert resolve_client_ip(_make_request("10.0.0.5", "198.51.100.7")) == "10.0.0.5"


def test_email_otp_lockout_single_use_and_challenge_invalidation(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _user, headers, _tokens = register_and_login(client, email="otp-hardening@acme.io")
    enabled = client.patch(
        "/api/v1/auth/2fa",
        headers=headers,
        json={"enabled": True, "password": "SecurePass123"},
    )
    assert enabled.status_code == 200

    sent_codes: list[str] = []

    def capture_email(_recipient: str, code: str) -> None:
        sent_codes.append(code)

    monkeypatch.setattr("app.api.routes.auth.send_email_otp", capture_email)

    first = client.post(
        "/api/v1/auth/login/json",
        json={"email": "otp-hardening@acme.io", "password": "SecurePass123"},
    )
    assert first.status_code == 200
    assert first.json()["requires_2fa"] is True
    first_challenge = first.json()["challenge_id"]
    first_code = sent_codes[-1]

    # Exhaust the attempt budget with wrong codes
    for _ in range(settings.EMAIL_OTP_MAX_ATTEMPTS):
        wrong = client.post(
            "/api/v1/auth/login/verify-otp",
            json={"challenge_id": first_challenge, "code": "000000"},
        )
        assert wrong.status_code == 401
    locked = client.post(
        "/api/v1/auth/login/verify-otp",
        json={"challenge_id": first_challenge, "code": first_code},
    )
    assert locked.status_code == 401

    # Requesting a new challenge invalidates any older pending challenge
    second = client.post(
        "/api/v1/auth/login/json",
        json={"email": "otp-hardening@acme.io", "password": "SecurePass123"},
    )
    assert second.status_code == 200
    second_challenge = second.json()["challenge_id"]
    old_challenge_with_new_code = client.post(
        "/api/v1/auth/login/verify-otp",
        json={"challenge_id": first_challenge, "code": sent_codes[-1]},
    )
    assert old_challenge_with_new_code.status_code == 401

    third = client.post(
        "/api/v1/auth/login/json",
        json={"email": "otp-hardening@acme.io", "password": "SecurePass123"},
    )
    assert third.status_code == 200
    # Second challenge was superseded by the third one
    superseded = client.post(
        "/api/v1/auth/login/verify-otp",
        json={"challenge_id": second_challenge, "code": sent_codes[-1]},
    )
    assert superseded.status_code == 401

    verified = client.post(
        "/api/v1/auth/login/verify-otp",
        json={"challenge_id": third.json()["challenge_id"], "code": sent_codes[-1]},
    )
    assert verified.status_code == 200
    assert "access_token" in verified.json()

    # Replaying a consumed challenge fails
    replay = client.post(
        "/api/v1/auth/login/verify-otp",
        json={"challenge_id": third.json()["challenge_id"], "code": sent_codes[-1]},
    )
    assert replay.status_code == 401


def test_api_security_headers_include_csp_and_corp(client: TestClient) -> None:
    resp = client.get("/api/v1/auth/me")
    assert resp.status_code == 401
    assert resp.headers["Content-Security-Policy"] == "default-src 'none'; frame-ancestors 'none'"
    assert resp.headers["X-Permitted-Cross-Domain-Policies"] == "none"
    assert resp.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    # Swagger docs outside the API prefix stay usable (no default-src 'none' CSP)
    assert "Content-Security-Policy" not in client.get("/openapi.json").headers
