"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]
_DEFAULT_DEV_SECRET = "local-dev-secret-key-replace-before-production-32bytes"


class Settings(BaseSettings):
    """Runtime settings for the Raktrix Control Plane API."""

    APP_NAME: str = "Raktrix Control Plane"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False
    API_V1_PREFIX: str = "/api/v1"
    AUTO_CREATE_TABLES: bool = False

    SECRET_KEY: str = _DEFAULT_DEV_SECRET
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 14

    RATE_LIMIT_PER_MINUTE: int = 120
    AUTH_RATE_LIMIT_PER_MINUTE: int = 20
    TRUSTED_PROXY_CIDRS: list[str] = []

    DATABASE_URL: str = "sqlite:///./raktrix_dev.db"
    REDIS_URL: str = ""
    REPOSITORY_ROOT: str = str(BACKEND_DIR / "repos")
    BACKEND_CORS_ORIGINS: list[str] = [
        "http://localhost:5180",
        "http://127.0.0.1:5180",
    ]

    # Phase 2+ integration configuration hooks (awaiting setup)
    GITHUB_APP_ID: str = ""
    GITHUB_APP_PRIVATE_KEY: str = ""
    GITHUB_WEBHOOK_SECRET: str = ""
    GITLEAKS_BINARY: str = "gitleaks"
    SEMGREP_BINARY: str = "semgrep"
    TRIVY_BINARY: str = "trivy"
    AI_PROVIDER: str = "none"
    OPENAI_API_KEY: str = ""
    OPENAI_BASE_URL: str = "https://api.openai.com/v1"
    OPENAI_MODEL: str = "gpt-4o-mini"
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3.1"

    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USERNAME: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM_EMAIL: str = "security@raktrix.local"
    SMTP_FROM_NAME: str = "Raktrix Security"
    SMTP_USE_TLS: bool = True
    SMTP_USE_SSL: bool = False
    SMTP_TIMEOUT_SECONDS: int = 10
    EMAIL_OTP_EXPIRE_MINUTES: int = 10
    EMAIL_OTP_MAX_ATTEMPTS: int = 5

    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    @field_validator("SECRET_KEY")
    @classmethod
    def validate_secret_key_length(cls, value: str) -> str:
        """Ensure JWT signing keys meet minimum HS256 entropy length."""
        if len(value) < 32:
            raise ValueError("SECRET_KEY must be at least 32 characters long")
        return value

    @field_validator("SMTP_HOST", "SMTP_USERNAME", "SMTP_FROM_EMAIL", "SMTP_FROM_NAME")
    @classmethod
    def reject_smtp_control_characters(cls, value: str) -> str:
        """Reject CR/LF/NUL in SMTP settings to block mail header injection."""
        if any(control in value for control in ("\r", "\n", "\x00")):
            raise ValueError("SMTP settings must not contain control characters")
        return value.strip()

    @field_validator("SMTP_PORT")
    @classmethod
    def validate_smtp_port(cls, value: int) -> int:
        if not 1 <= value <= 65535:
            raise ValueError("SMTP_PORT must be between 1 and 65535")
        return value

    @field_validator("SMTP_TIMEOUT_SECONDS")
    @classmethod
    def validate_smtp_timeout(cls, value: int) -> int:
        if not 1 <= value <= 120:
            raise ValueError("SMTP_TIMEOUT_SECONDS must be between 1 and 120")
        return value

    @model_validator(mode="after")
    def validate_smtp_configuration(self) -> "Settings":
        """Fail fast on contradictory or incomplete SMTP relay settings."""
        if self.SMTP_USE_TLS and self.SMTP_USE_SSL:
            raise ValueError(
                "SMTP_USE_TLS (STARTTLS) and SMTP_USE_SSL (implicit TLS) are mutually exclusive"
            )
        if self.SMTP_USERNAME and not self.SMTP_PASSWORD:
            raise ValueError("SMTP_PASSWORD is required when SMTP_USERNAME is set")
        if self.SMTP_HOST and self.SMTP_PORT == 465 and not self.SMTP_USE_SSL:
            raise ValueError("SMTP_PORT 465 requires SMTP_USE_SSL=true (implicit TLS)")
        if self.SMTP_HOST and self.SMTP_USE_SSL and self.SMTP_PORT == 587:
            raise ValueError(
                "SMTP_PORT 587 uses STARTTLS; set SMTP_USE_SSL=false and SMTP_USE_TLS=true"
            )
        return self

    @property
    def smtp_configured(self) -> bool:
        """Return True when an SMTP relay host is configured."""
        return bool(self.SMTP_HOST)

    @property
    def is_sqlite(self) -> bool:
        """Return True when configured with a SQLite connection string."""
        return self.DATABASE_URL.startswith("sqlite")

    @property
    def is_postgresql(self) -> bool:
        """Return True when configured with a PostgreSQL connection string."""
        return self.DATABASE_URL.startswith("postgresql")

    def validate_production_readiness(self) -> None:
        """Reject predictable signing secrets in every environment."""
        if (
            self.SECRET_KEY == _DEFAULT_DEV_SECRET
            or "replace-with" in self.SECRET_KEY.lower()
        ):
            raise RuntimeError("Insecure SECRET_KEY is not allowed")


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    cfg = Settings()
    cfg.validate_production_readiness()
    return cfg


settings = get_settings()
