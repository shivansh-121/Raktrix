"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path

from pydantic import field_validator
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
    SMTP_USE_TLS: bool = True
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
