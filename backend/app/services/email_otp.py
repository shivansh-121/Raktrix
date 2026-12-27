"""Secure email OTP generation, delivery, and verification helpers."""

import secrets
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from app.core.config import settings
from app.core.security import hash_token


def generate_email_otp() -> tuple[str, str]:
    code = f"{secrets.randbelow(1_000_000):06d}"
    return code, hash_token(code)


def otp_expiry() -> datetime:
    return datetime.now(timezone.utc) + timedelta(
        minutes=settings.EMAIL_OTP_EXPIRE_MINUTES
    )


def send_email_otp(recipient: str, code: str) -> None:
    """Send a one-time login code through the configured SMTP relay."""
    if not settings.SMTP_HOST:
        raise RuntimeError("SMTP_HOST is not configured")

    message = EmailMessage()
    message["Subject"] = "Your Raktrix login verification code"
    message["From"] = settings.SMTP_FROM_EMAIL
    message["To"] = recipient
    message.set_content(
        f"Your Raktrix verification code is {code}. "
        f"It expires in {settings.EMAIL_OTP_EXPIRE_MINUTES} minutes."
    )
    message.add_alternative(
        f"""
        <html><body style="font-family:Arial,sans-serif;background:#050505;color:#f5f5f5;padding:24px">
        <h2>Raktrix login verification</h2>
        <p>Your one-time code:</p>
        <p style="font-size:32px;font-weight:bold;letter-spacing:6px;color:#22e06a">{code}</p>
        <p>This code expires in {settings.EMAIL_OTP_EXPIRE_MINUTES} minutes.</p>
        </body></html>
        """,
        subtype="html",
    )

    with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=10) as smtp:
        if settings.SMTP_USE_TLS:
            smtp.starttls()
        if settings.SMTP_USERNAME:
            smtp.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
        smtp.send_message(message)
