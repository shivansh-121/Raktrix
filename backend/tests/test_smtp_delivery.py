"""SMTP relay delivery tests: TLS modes, auth, headers, failure handling, real socket loop."""

from __future__ import annotations

import re
import smtplib
import socketserver
import ssl
import threading
from collections.abc import Iterator
from email import message_from_bytes, policy
from email.message import EmailMessage
from email.utils import formataddr

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import func, select

from app.core.config import Settings, settings
from app.database.session import SessionLocal
from app.models import AuditLog, EmailOtpChallenge
from app.services import email_otp
from app.services.email_otp import EmailDeliveryError
from tests.conftest import register_and_login


class FakeSMTP:
    instances: list[FakeSMTP] = []
    connect_error: Exception | None = None

    def __init__(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        context: ssl.SSLContext | None = None,
    ) -> None:
        if type(self).connect_error is not None:
            raise type(self).connect_error
        self.host = host
        self.port = port
        self.timeout = timeout
        self.context = context
        self.calls: list[object] = []
        self.sent: list[EmailMessage] = []
        type(self).instances.append(self)

    def __enter__(self) -> FakeSMTP:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> bool:
        self.calls.append("close")
        return False

    def ehlo(self) -> tuple[int, bytes]:
        self.calls.append("ehlo")
        return (250, b"ok")

    def starttls(self, *, context: ssl.SSLContext | None = None) -> tuple[int, bytes]:
        self.calls.append(("starttls", context))
        return (220, b"ready")

    def login(self, username: str, password: str) -> tuple[int, bytes]:
        self.calls.append(("login", username, password))
        return (235, b"ok")

    def send_message(self, message: EmailMessage) -> dict[str, object]:
        self.calls.append("send_message")
        self.sent.append(message)
        return {}


@pytest.fixture
def configure_smtp(monkeypatch: pytest.MonkeyPatch):
    def _configure(**overrides: object) -> None:
        values: dict[str, object] = {
            "SMTP_HOST": "smtp.test.local",
            "SMTP_PORT": 587,
            "SMTP_USERNAME": "mailer@test.local",
            "SMTP_PASSWORD": "smtp-secret",
            "SMTP_FROM_EMAIL": "security@test.local",
            "SMTP_FROM_NAME": "Raktrix Security",
            "SMTP_USE_TLS": True,
            "SMTP_USE_SSL": False,
            "SMTP_TIMEOUT_SECONDS": 5,
            "EMAIL_OTP_EXPIRE_MINUTES": 10,
        }
        values.update(overrides)
        for key, value in values.items():
            monkeypatch.setattr(settings, key, value)

    return _configure


@pytest.fixture
def fake_smtp(monkeypatch: pytest.MonkeyPatch) -> Iterator[type[FakeSMTP]]:
    FakeSMTP.instances = []
    FakeSMTP.connect_error = None
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    yield FakeSMTP
    FakeSMTP.instances = []
    FakeSMTP.connect_error = None


@pytest.fixture
def fake_ssl_smtp(monkeypatch: pytest.MonkeyPatch) -> Iterator[type[FakeSMTP]]:
    FakeSMTP.instances = []
    FakeSMTP.connect_error = None
    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSMTP)
    yield FakeSMTP
    FakeSMTP.instances = []
    FakeSMTP.connect_error = None


def test_starttls_delivery_authenticates_and_builds_headers(
    fake_smtp: type[FakeSMTP],
    configure_smtp,
) -> None:
    configure_smtp()

    email_otp.send_email_otp("Analyst@Example.com", "123456")

    assert len(fake_smtp.instances) == 1
    smtp = fake_smtp.instances[0]
    assert (smtp.host, smtp.port, smtp.timeout) == ("smtp.test.local", 587, 5)
    assert smtp.calls[0] == "ehlo"
    starttls_call = smtp.calls[1]
    assert isinstance(starttls_call, tuple)
    assert starttls_call[0] == "starttls"
    assert isinstance(starttls_call[1], ssl.SSLContext)
    assert smtp.calls[2:] == [
        "ehlo",
        ("login", "mailer@test.local", "smtp-secret"),
        "send_message",
        "close",
    ]

    message = smtp.sent[0]
    assert message["To"] == "Analyst@Example.com"
    assert message["From"] == formataddr(("Raktrix Security", "security@test.local"))
    assert message["Subject"] == "Your Raktrix login verification code"
    assert message["Date"]
    assert message["Message-ID"].endswith("@test.local>")
    plain = message.get_body(preferencelist=("plain",)).get_content()
    html = message.get_body(preferencelist=("html",)).get_content()
    assert "123456" in plain
    assert "10 minutes" in plain
    assert "sign in" in plain
    assert "123456" in html
    assert "#22e06a" in html


def test_implicit_tls_uses_smtp_ssl_without_starttls(
    monkeypatch: pytest.MonkeyPatch,
    fake_ssl_smtp: type[FakeSMTP],
    configure_smtp,
) -> None:
    class ForbiddenSMTP:
        def __init__(self, *args: object, **kwargs: object) -> None:
            raise AssertionError("plain smtplib.SMTP must not be used with SMTP_USE_SSL")

    configure_smtp(SMTP_PORT=465, SMTP_USE_TLS=False, SMTP_USE_SSL=True)
    monkeypatch.setattr(smtplib, "SMTP", ForbiddenSMTP)

    email_otp.send_email_otp("ssl@example.com", "654321")

    assert len(fake_ssl_smtp.instances) == 1
    smtp = fake_ssl_smtp.instances[0]
    assert (smtp.host, smtp.port) == ("smtp.test.local", 465)
    assert isinstance(smtp.context, ssl.SSLContext)
    assert smtp.calls == [
        "ehlo",
        ("login", "mailer@test.local", "smtp-secret"),
        "send_message",
        "close",
    ]
    assert smtp.sent[0]["To"] == "ssl@example.com"


def test_delivery_without_credentials_skips_login_and_starttls(
    fake_smtp: type[FakeSMTP],
    configure_smtp,
) -> None:
    configure_smtp(SMTP_USERNAME="", SMTP_PASSWORD="", SMTP_USE_TLS=False)

    email_otp.send_email_otp("noauth@example.com", "111111")

    smtp = fake_smtp.instances[0]
    assert smtp.calls == ["ehlo", "send_message", "close"]


def test_unconfigured_smtp_raises_delivery_error(configure_smtp) -> None:
    configure_smtp(SMTP_HOST="")

    with pytest.raises(EmailDeliveryError, match="SMTP_HOST"):
        email_otp.send_email_otp("user@example.com", "222222")


def test_relay_failure_is_wrapped_as_delivery_error(
    fake_smtp: type[FakeSMTP],
    configure_smtp,
) -> None:
    configure_smtp()
    fake_smtp.connect_error = OSError("connection refused")

    with pytest.raises(EmailDeliveryError, match="rejected or dropped"):
        email_otp.send_email_otp("user@example.com", "333333")


def test_login_returns_503_and_rolls_back_challenge_when_relay_fails(
    client: TestClient,
    fake_smtp: type[FakeSMTP],
    configure_smtp,
) -> None:
    configure_smtp()
    fake_smtp.connect_error = OSError("connection refused")
    _user, headers, _tokens = register_and_login(client, email="smtp-fail@example.com")
    enabled = client.patch(
        "/api/v1/auth/2fa",
        headers=headers,
        json={"enabled": True, "password": "SecurePass123"},
    )
    assert enabled.status_code == 200

    response = client.post(
        "/api/v1/auth/login/json",
        json={"email": "smtp-fail@example.com", "password": "SecurePass123"},
    )

    assert response.status_code == 503
    assert (
        response.json()["detail"]
        == "Unable to send the verification code. Please try again."
    )
    with SessionLocal() as db:
        assert db.scalar(select(func.count()).select_from(EmailOtpChallenge)) == 0
        failure = db.scalar(
            select(AuditLog).where(AuditLog.action == "auth.two_factor.delivery_failed")
        )
        assert failure is not None
        assert failure.details_json == {"reason": "email_delivery_failed"}


class _InboxServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], handler: type) -> None:
        super().__init__(server_address, handler)
        self.messages: list[str] = []


class _SMTPHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        self.wfile.write(b"220 localhost ESMTP Raktrix test server\r\n")
        data_mode = False
        data_lines: list[str] = []
        while True:
            raw = self.rfile.readline()
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if data_mode:
                if line == ".":
                    data_mode = False
                    self.server.messages.append("\n".join(data_lines))
                    data_lines = []
                    self.wfile.write(b"250 2.0.0 OK queued\r\n")
                else:
                    data_lines.append(line[1:] if line.startswith("..") else line)
                continue
            command = line.upper()
            if command.startswith(("EHLO", "HELO")):
                self.wfile.write(b"250-localhost\r\n250 8BITMIME\r\n")
            elif command.startswith("MAIL FROM"):
                self.wfile.write(b"250 2.1.0 OK\r\n")
            elif command.startswith("RCPT TO"):
                self.wfile.write(b"250 2.1.5 OK\r\n")
            elif command == "DATA":
                data_mode = True
                self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            elif command == "QUIT":
                self.wfile.write(b"221 2.0.0 Bye\r\n")
                break
            else:
                self.wfile.write(b"250 OK\r\n")


def test_end_to_end_socket_delivery_and_otp_verification(
    client: TestClient,
    configure_smtp,
) -> None:
    server = _InboxServer(("127.0.0.1", 0), _SMTPHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        configure_smtp(
            SMTP_HOST="127.0.0.1",
            SMTP_PORT=server.server_address[1],
            SMTP_USERNAME="",
            SMTP_PASSWORD="",
            SMTP_USE_TLS=False,
            SMTP_USE_SSL=False,
        )
        _user, headers, _tokens = register_and_login(
            client, email="real-smtp@example.com"
        )
        enabled = client.patch(
            "/api/v1/auth/2fa",
            headers=headers,
            json={"enabled": True, "password": "SecurePass123"},
        )
        assert enabled.status_code == 200
        login = client.post(
            "/api/v1/auth/login/json",
            json={"email": "real-smtp@example.com", "password": "SecurePass123"},
        )
        assert login.status_code == 200
        challenge_id = login.json()["challenge_id"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert len(server.messages) == 1
    delivered = message_from_bytes(
        server.messages[0].encode("utf-8"), policy=policy.default
    )
    assert delivered["To"] == "real-smtp@example.com"
    assert delivered["From"] == formataddr(
        ("Raktrix Security", "security@test.local")
    )
    plain_body = delivered.get_body(preferencelist=("plain",)).get_content()
    match = re.search(r"\b(\d{6})\b", plain_body)
    assert match is not None

    verified = client.post(
        "/api/v1/auth/login/verify-otp",
        json={"challenge_id": challenge_id, "code": match.group(1)},
    )
    assert verified.status_code == 200, verified.text
    assert "access_token" in verified.json()


def test_cli_test_email_reports_success_and_failure(
    fake_smtp: type[FakeSMTP],
    configure_smtp,
    capsys: pytest.CaptureFixture[str],
) -> None:
    configure_smtp()

    assert email_otp.main(["email_otp", "ops@example.com"]) == 0
    assert "SMTP delivery succeeded" in capsys.readouterr().out
    assert fake_smtp.instances[0].sent[0]["Subject"] == "Raktrix SMTP delivery test"

    assert email_otp.main(["email_otp"]) == 2
    assert "Usage:" in capsys.readouterr().err

    configure_smtp(SMTP_HOST="")
    assert email_otp.main(["email_otp", "ops@example.com"]) == 1
    assert "SMTP delivery failed" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"SMTP_USE_TLS": True, "SMTP_USE_SSL": True}, "mutually exclusive"),
        ({"SMTP_PORT": 465, "SMTP_USE_TLS": True, "SMTP_USE_SSL": False}, "requires SMTP_USE_SSL"),
        ({"SMTP_PORT": 587, "SMTP_USE_TLS": False, "SMTP_USE_SSL": True}, "uses STARTTLS"),
        ({"SMTP_USERNAME": "user@test.local", "SMTP_PASSWORD": ""}, "SMTP_PASSWORD is required"),
        ({"SMTP_HOST": "smtp.test.local\r\nBcc: evil@example.com"}, "control characters"),
        ({"SMTP_FROM_NAME": "Raktrix\r\nBcc: evil@example.com"}, "control characters"),
        ({"SMTP_PORT": 70000}, "between 1 and 65535"),
        ({"SMTP_TIMEOUT_SECONDS": 0}, "between 1 and 120"),
    ],
)
def test_settings_reject_invalid_smtp_configuration(
    overrides: dict[str, object],
    message: str,
) -> None:
    values: dict[str, object] = {
        "SMTP_HOST": "smtp.test.local",
        "SMTP_PORT": 587,
        "SMTP_USERNAME": "user@test.local",
        "SMTP_PASSWORD": "secret",
        "SMTP_USE_TLS": True,
        "SMTP_USE_SSL": False,
    }
    values.update(overrides)

    with pytest.raises(ValidationError, match=message):
        Settings(_env_file=None, **values)


def test_settings_validate_valid_smtp_modes() -> None:
    implicit_tls = Settings(
        _env_file=None,
        SMTP_HOST="smtp.test.local",
        SMTP_PORT=465,
        SMTP_USERNAME="user@test.local",
        SMTP_PASSWORD="secret",
        SMTP_USE_TLS=False,
        SMTP_USE_SSL=True,
    )
    assert implicit_tls.smtp_configured is True

    unconfigured = Settings(_env_file=None, SMTP_HOST="")
    assert unconfigured.smtp_configured is False
