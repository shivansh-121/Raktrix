"""Pytest fixtures configuring an Alembic-migrated test database."""

import os
import sys
import tempfile
import uuid
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

_EXTERNAL_DATABASE_URL = os.environ.get("RAKTRIX_TEST_DATABASE_URL", "").strip()
_TEMP_DIR: tempfile.TemporaryDirectory[str] | None = None

if _EXTERNAL_DATABASE_URL:
    os.environ["DATABASE_URL"] = _EXTERNAL_DATABASE_URL
else:
    _TEMP_DIR = tempfile.TemporaryDirectory(prefix="raktrix_test_")
    _TEST_DB_PATH = Path(_TEMP_DIR.name) / "raktrix_test.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{_TEST_DB_PATH.as_posix()}"
os.environ["REDIS_URL"] = os.environ.get("RAKTRIX_TEST_REDIS_URL", "").strip()
os.environ["ENVIRONMENT"] = "test"
os.environ["AUTO_CREATE_TABLES"] = "false"
os.environ["SECRET_KEY"] = "test-suite-secret-key-at-least-32-characters-long"
os.environ["RATE_LIMIT_PER_MINUTE"] = "1000"
os.environ["AUTH_RATE_LIMIT_PER_MINUTE"] = "100"

from app.core.config import get_settings  # noqa: E402

get_settings.cache_clear()

from app.core.rate_limit import rate_limiter  # noqa: E402
from app.core.security import create_access_token  # noqa: E402
from app.database.session import SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import (  # noqa: E402
    Agent,
    AgentEnrollment,
    Asset,
    AuditLog,
    BackendService,
    DatabaseConnection,
    EmailOtpChallenge,
    Incident,
    Integration,
    Membership,
    Notification,
    Organization,
    PushSubscription,
    RefreshToken,
    Repository,
    ScanRun,
    SecurityEvent,
    SecurityFinding,
    SecurityPolicy,
    User,
    Vulnerability,
    WebhookDelivery,
)


@pytest.fixture(scope="session", autouse=True)
def apply_alembic_migrations():
    """Run real Alembic migrations onto the isolated test database."""
    alembic_cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", os.environ["DATABASE_URL"])
    command.upgrade(alembic_cfg, "head")
    yield
    engine.dispose()
    if _TEMP_DIR is not None:
        _TEMP_DIR.cleanup()


@pytest.fixture(autouse=True)
def clean_database_and_rate_limiter():
    """Reset table contents and in-memory rate limits before each test."""
    rate_limiter.reset()
    with SessionLocal() as db:
        for model in (
            Notification,
            SecurityPolicy,
            PushSubscription,
            Agent,
            AgentEnrollment,
            Incident,
            SecurityEvent,
            EmailOtpChallenge,
            BackendService,
            DatabaseConnection,
            SecurityFinding,
            Vulnerability,
            ScanRun,
            WebhookDelivery,
            Repository,
            Integration,
            AuditLog,
            Asset,
            Membership,
            RefreshToken,
            Organization,
            User,
        ):
            db.query(model).delete()
        db.commit()
    yield
    rate_limiter.reset()


@pytest.fixture
def client():
    """Return a FastAPI TestClient running full application lifespan."""
    with TestClient(app) as test_client:
        yield test_client


def register_and_login(
    client: TestClient,
    *,
    email: str,
    password: str = "SecurePass123",
    full_name: str = "Security Engineer",
) -> tuple[dict, dict[str, str], dict]:
    """Helper to register a user and return (user_json, auth_headers, token_pair)."""
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": full_name},
    )
    assert reg.status_code == 201, reg.text
    login = client.post(
        "/api/v1/auth/login/json",
        json={"email": email, "password": password},
    )
    assert login.status_code == 200, login.text
    tokens = login.json()
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    return reg.json(), headers, tokens


def create_organization(
    client: TestClient,
    headers: dict[str, str],
    *,
    name: str,
    description: str = "Test tenant",
) -> dict:
    """Helper to create an organization for the authenticated caller."""
    resp = client.post(
        "/api/v1/organizations",
        json={"name": name, "description": description},
        headers=headers,
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def enable_mfa_for_test(
    user: dict,
) -> dict[str, str]:
    """Create a test MFA-verified access token for policy mutation tests."""
    with SessionLocal() as db:
        db.query(User).filter(User.uuid == uuid.UUID(user["id"])).update(
            {"two_factor_enabled": True}
        )
        db.commit()
    token = create_access_token(
        subject=user["id"],
        extra_claims={"mfa_verified": True},
    )
    return {"Authorization": f"Bearer {token}"}
