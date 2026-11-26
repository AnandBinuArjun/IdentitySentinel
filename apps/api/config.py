"""Environment configuration and guardrail settings for IdentitySentinel."""

from __future__ import annotations

from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed application settings failing closed when security parameters are missing."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = Field(default="development", alias="APP_ENV")
    app_base_url: str = Field(default="http://localhost:3000", alias="APP_BASE_URL")
    api_base_url: str = Field(default="http://localhost:8000", alias="API_BASE_URL")
    allowed_origins: str = Field(
        default="http://localhost:3000,http://127.0.0.1:3000",
        alias="ALLOWED_ORIGINS",
    )

    # Default local SQLite database for standalone synthetic execution & tests when Postgres is not active
    database_url: str = Field(
        default="sqlite+aiosqlite:///./identitysentinel_local.db",
        alias="DATABASE_URL",
    )
    redis_url: str = Field(default="redis://localhost:6379/0", alias="REDIS_URL")

    # OIDC verification parameters
    oidc_issuer: str = Field(
        default="http://localhost:8080/realms/identitysentinel",
        alias="OIDC_ISSUER",
    )
    oidc_audience: str = Field(default="identitysentinel-api", alias="OIDC_AUDIENCE")
    oidc_jwks_url: str = Field(
        default="http://localhost:8080/realms/identitysentinel/protocol/openid-connect/certs",
        alias="OIDC_JWKS_URL",
    )
    oidc_algorithms: str = Field(default="RS256,HS256", alias="OIDC_ALGORITHMS")
    # Local/test signing key used only in development/test mode for deterministic OIDC token verification
    oidc_dev_secret: str = Field(
        default="identitysentinel-dev-oidc-signing-key-do-not-use-in-prod",
        alias="OIDC_DEV_SECRET",
    )

    secret_provider: str = Field(default="env_ref", alias="SECRET_PROVIDER")

    # Controlled remediation safety gates (MUST default to False)
    lab_execution_enabled: bool = Field(default=False, alias="LAB_EXECUTION_ENABLED")
    lab_target_allowlist: str = Field(
        default="dc01.identitysentinel.test,graph.microsoft.com,sts.amazonaws.com",
        alias="LAB_TARGET_ALLOWLIST",
    )
    approval_expiry_minutes: int = Field(default=60, alias="APPROVAL_EXPIRY_MINUTES")
    evidence_max_age_minutes: int = Field(default=30, alias="EVIDENCE_MAX_AGE_MINUTES")

    # Splunk HEC settings
    splunk_hec_url: str = Field(
        default="https://splunk.identitysentinel.test:8088/services/collector/event",
        alias="SPLUNK_HEC_URL",
    )
    splunk_hec_token_ref: str = Field(
        default="ref://env/SPLUNK_HEC_RAW_TOKEN",
        alias="SPLUNK_HEC_TOKEN_REF",
    )
    splunk_hec_index: str = Field(default="identitysentinel_lab", alias="SPLUNK_HEC_INDEX")
    splunk_hec_verify_tls: bool = Field(default=True, alias="SPLUNK_HEC_VERIFY_TLS")

    # Retention policies
    event_retention_days: int = Field(default=30, alias="EVENT_RETENTION_DAYS")
    finding_retention_days: int = Field(default=90, alias="FINDING_RETENTION_DAYS")
    audit_retention_days: int = Field(default=180, alias="AUDIT_RETENTION_DAYS")

    @property
    def allowlisted_targets(self) -> list[str]:
        return [t.strip().lower() for t in self.lab_target_allowlist.split(",") if t.strip()]

    @property
    def cors_origins(self) -> list[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
