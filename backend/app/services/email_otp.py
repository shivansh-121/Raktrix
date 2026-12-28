"""Secure email OTP generation, SMTP delivery, and verification helpers."""

from __future__ import annotations

import secrets
import smtplib
import ssl
import sys
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid

from app.core.config import settings
from app.core.logging import get_logger
from app.core.security import hash_token

logger = get_logger("email_otp")


class EmailDeliveryError(RuntimeError):
    """Raised when the configured SMTP relay is unavailable or rejects mail."""


def generate_email_otp() -> tuple[str, str]:
    code = f"{secrets.randbelow(1_000_000):06d}"
    return code, hash_token(code)


def otp_expiry() -> datetime:
    return datetime.now(timezone.utc) + timedelta(
        minutes=settings.EMAIL_OTP_EXPIRE_MINUTES
    )


def _from_header() -> str:
    name = settings.SMTP_FROM_NAME
    address = settings.SMTP_FROM_EMAIL
    return formataddr((name, address)) if name else address


def _build_message(recipient: str, subject: str, plain: str, html: str) -> EmailMessage:
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = _from_header()
    message["To"] = recipient
    message["Date"] = formatdate(localtime=False)
    sender_domain = settings.SMTP_FROM_EMAIL.rpartition("@")[2] or None
    message["Message-ID"] = make_msgid(domain=sender_domain)
    message.set_content(plain)
    message.add_alternative(html, subtype="html")
    return message


def _authenticate_and_send(smtp: smtplib.SMTP, message: EmailMessage) -> None:
    if settings.SMTP_USERNAME:
        smtp.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
    smtp.send_message(message)


def _deliver(message: EmailMessage, recipient: str) -> None:
    """Deliver an EmailMessage through the configured SMTP relay."""
    host = settings.SMTP_HOST
    if not host:
        raise EmailDeliveryError("SMTP_HOST is not configured")

    port = settings.SMTP_PORT
    timeout = settings.SMTP_TIMEOUT_SECONDS
    context = ssl.create_default_context()
    try:
        if settings.SMTP_USE_SSL:
            with smtplib.SMTP_SSL(host, port, timeout=timeout, context=context) as smtp:
                smtp.ehlo()
                _authenticate_and_send(smtp, message)
            return
        with smtplib.SMTP(host, port, timeout=timeout) as smtp:
            smtp.ehlo()
            if settings.SMTP_USE_TLS:
                smtp.starttls(context=context)
                smtp.ehlo()
            _authenticate_and_send(smtp, message)
    except (smtplib.SMTPException, OSError) as exc:
        logger.warning(
            "SMTP delivery failed",
            extra={
                "extra_fields": {
                    "host": host,
                    "port": port,
                    "recipient_domain": recipient.rpartition("@")[2] or None,
                    "error_type": type(exc).__name__,
                }
            },
        )
        raise EmailDeliveryError(
            "SMTP relay rejected or dropped the message"
        ) from exc


def build_otp_message(recipient: str, code: str) -> EmailMessage:
    """Build the one-time-code email with plain-text and HTML bodies."""
    minutes = settings.EMAIL_OTP_EXPIRE_MINUTES
    plain = (
        f"Your Raktrix verification code is {code}.\n\n"
        f"This code expires in {minutes} minutes and can be used once.\n"
        "If you did not try to sign in, change your password immediately.\n"
    )
    html = f"""<!doctype html>
<html lang="en">
  <body style="margin:0;padding:24px;background:#050505;color:#f5f5f5;font-family:Arial,Helvetica,sans-serif">
    <div style="max-width:480px;margin:0 auto;background:#0b0f0d;border:1px solid #143d2a;border-radius:12px;padding:28px">
      <h2 style="margin:0 0 12px;font-size:20px;color:#f5f5f5">Raktrix login verification</h2>
      <p style="margin:0 0 8px;font-size:14px;color:#b5c2ba">Your one-time verification code is:</p>
      <p style="margin:0 0 16px;font-size:32px;font-weight:bold;letter-spacing:6px;color:#22e06a">{code}</p>
      <p style="margin:0 0 8px;font-size:14px;color:#b5c2ba">This code expires in {minutes} minutes and can be used once.</p>
      <p style="margin:0;font-size:12px;color:#8a978f">If you did not try to sign in, change your password immediately.</p>
    </div>
  </body>
</html>
"""
    return _build_message(
        recipient, "Your Raktrix login verification code", plain, html
    )


def send_email_otp(recipient: str, code: str) -> None:
    """Send a one-time login code through the configured SMTP relay."""
    _deliver(build_otp_message(recipient, code), recipient)


def send_test_email(recipient: str) -> None:
    """Send a delivery-check email using the configured SMTP relay."""
    plain = (
        "This is a Raktrix SMTP delivery test.\n\n"
        "If you received this message, the configured mail relay can deliver "
        "login verification codes.\n"
    )
    html = """<!doctype html>
<html lang="en">
  <body style="margin:0;padding:24px;background:#050505;color:#f5f5f5;font-family:Arial,Helvetica,sans-serif">
    <div style="max-width:480px;margin:0 auto;background:#0b0f0d;border:1px solid #143d2a;border-radius:12px;padding:28px">
      <h2 style="margin:0 0 12px;font-size:20px;color:#22e06a">Raktrix SMTP delivery test</h2>
      <p style="margin:0;font-size:14px;color:#b5c2ba">If you received this message, the configured mail relay can deliver login verification codes.</p>
    </div>
  </body>
</html>
"""
    _deliver(
        _build_message(recipient, "Raktrix SMTP delivery test", plain, html),
        recipient,
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: send a test email to verify real SMTP delivery."""
    args = list(sys.argv if argv is None else argv)
    recipient = args[1].strip() if len(args) > 1 else ""
    if len(args) != 2 or "@" not in recipient:
        print(
            "Usage: python -m app.services.email_otp recipient@example.com",
            file=sys.stderr,
        )
        return 2
    try:
        send_test_email(recipient)
    except EmailDeliveryError as exc:
        print(
            f"SMTP delivery failed via {settings.SMTP_HOST or '(unset)'}"
            f":{settings.SMTP_PORT}: {exc}",
            file=sys.stderr,
        )
        return 1
    transport = (
        "implicit TLS"
        if settings.SMTP_USE_SSL
        else "STARTTLS" if settings.SMTP_USE_TLS else "plaintext"
    )
    print(
        f"SMTP delivery succeeded via {settings.SMTP_HOST}:{settings.SMTP_PORT} "
        f"({transport}) for {recipient}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
