"""Centralized, validated application configuration loaded from environment variables.

Fail-closed rules (enforced at startup by ``Settings._enforce_fail_closed``):
- Outside local dev (``local`` / ``dev`` / ``development``) RAPIDAPI_PROXY_SECRET is required
  and must be at least ``MIN_PROXY_SECRET_LENGTH`` characters.
- ALLOW_DEV_BYPASS=true is rejected outside local dev instead of being silently ignored.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, computed_field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

LOCAL_DEV_ENVS = frozenset({"local", "dev", "development"})
DOCS_DEFAULT_ENVS = frozenset({"local", "dev", "development", "staging"})
MIN_PROXY_SECRET_LENGTH = 16


class Settings(BaseSettings):
    """Typed runtime settings for Perimeter & Reliability API."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- Service identity -------------------------------------------------------------
    app_name: str = "Perimeter & Reliability API"
    app_version: str = "1.1.0"
    app_env: Literal["local", "dev", "development", "staging", "production", "test"] = "production"
    log_level: str = "INFO"

    # --- RapidAPI Gateway proxy secret ------------------------------------------------
    rapidapi_proxy_secret: str | None = Field(default=None)
    allow_dev_bypass: bool = Field(default=False)

    # --- OpenAPI docs (None => enabled in local/dev/staging only) ---------------------
    enable_docs: bool | None = Field(default=None)

    # --- Redis / Upstash --------------------------------------------------------------
    redis_url: str | None = Field(default=None)
    redis_connect_timeout_seconds: float = Field(default=0.5, gt=0.05, le=10.0)
    redis_socket_timeout_seconds: float = Field(default=0.5, gt=0.05, le=10.0)
    redis_breaker_open_seconds: float = Field(default=30.0, ge=1.0, le=600.0)

    # --- Per-endpoint cache TTLs (seconds) --------------------------------------------
    cache_ttl_ssrf_seconds: int = Field(default=300, ge=0, le=86400)
    cache_ttl_headers_seconds: int = Field(default=900, ge=0, le=86400)
    cache_ttl_email_risk_seconds: int = Field(default=3600, ge=0, le=604800)
    cache_ttl_domain_auth_seconds: int = Field(default=1800, ge=0, le=86400)
    cache_ttl_mx_seconds: int = Field(default=3600, ge=0, le=86400)
    cache_ttl_rdap_seconds: int = Field(default=86400, ge=0, le=604800)
    rdap_not_found_cache_seconds: int = Field(default=3600, ge=0, le=86400)
    rdap_rate_limit_cache_seconds: int = Field(default=60, ge=1, le=3600)

    # --- Outbound HTTP (per-phase timeouts + connection limits) -----------------------
    http_connect_timeout_seconds: float = Field(default=3.0, gt=0.1, le=20.0)
    http_read_timeout_seconds: float = Field(default=5.0, gt=0.1, le=20.0)
    http_write_timeout_seconds: float = Field(default=3.0, gt=0.1, le=20.0)
    http_pool_timeout_seconds: float = Field(default=2.0, gt=0.1, le=20.0)
    http_max_connections: int = Field(default=50, ge=1, le=500)
    http_max_keepalive_connections: int = Field(default=10, ge=0, le=200)

    # --- DNS / TLS --------------------------------------------------------------------
    dns_timeout_seconds: float = Field(default=2.5, gt=0.2, le=15.0)
    dns_concurrency: int = Field(default=8, ge=1, le=64)
    tls_timeout_seconds: float = Field(default=4.0, gt=0.5, le=15.0)

    # --- Wall-clock deadlines per operation (C4) --------------------------------------
    ssrf_deadline_seconds: float = Field(default=10.0, gt=0.5, le=60.0)
    headers_deadline_seconds: float = Field(default=12.0, gt=0.5, le=60.0)
    rdap_deadline_seconds: float = Field(default=5.0, gt=0.5, le=30.0)
    domain_auth_deadline_seconds: float = Field(default=10.0, gt=0.5, le=60.0)

    # --- Outbound request policy (A8) -------------------------------------------------
    max_redirect_hops: int = Field(default=5, ge=0, le=5)
    allowed_outbound_ports: list[int] = Field(default_factory=lambda: [80, 443, 8080, 8443])

    # --- SPF / DKIM evaluation caps ---------------------------------------------------
    spf_max_recursion_depth: int = Field(default=10, ge=1, le=20)
    spf_max_dns_lookups: int = Field(default=20, ge=11, le=50)
    spf_max_void_lookups: int = Field(default=2, ge=0, le=10)
    dkim_max_selectors: int = Field(default=10, ge=1, le=20)

    # --- RDAP -------------------------------------------------------------------------
    rdap_base_url: str = Field(default="https://rdap.org/domain")
    rdap_max_response_bytes: int = Field(default=262_144, ge=4096, le=2_097_152)

    # --- Request hygiene / DoS limits -------------------------------------------------
    max_request_body_bytes: int = Field(default=262_144, ge=1024, le=2_097_152)
    max_json_depth: int = Field(default=10, ge=2, le=32)

    user_agent: str = "PerimeterReliabilityAPI/1.1 (+https://rapidapi.com)"

    @field_validator("allowed_outbound_ports")
    @classmethod
    def _validate_ports(cls, value: list[int]) -> list[int]:
        if not value:
            raise ValueError("ALLOWED_OUTBOUND_PORTS must contain at least one port.")
        for port in value:
            if not 1 <= int(port) <= 65535:
                raise ValueError(f"Invalid outbound port {port}.")
        return sorted({int(p) for p in value})

    @field_validator("rdap_base_url")
    @classmethod
    def _validate_rdap_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not cleaned.startswith("https://"):
            raise ValueError("RDAP_BASE_URL must use https://")
        return cleaned

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_local_dev(self) -> bool:
        return self.app_env in LOCAL_DEV_ENVS

    @computed_field  # type: ignore[prop-decorator]
    @property
    def docs_enabled(self) -> bool:
        if self.enable_docs is not None:
            return self.enable_docs
        return self.app_env in DOCS_DEFAULT_ENVS

    @computed_field  # type: ignore[prop-decorator]
    @property
    def proxy_secret_bypass_active(self) -> bool:
        """Bypass is ONLY allowed when explicitly opted-in AND running in local dev."""
        return bool(self.allow_dev_bypass and self.is_local_dev)

    @model_validator(mode="after")
    def _enforce_fail_closed(self) -> "Settings":
        if self.is_local_dev:
            return self
        if self.allow_dev_bypass:
            raise ValueError(
                f"ALLOW_DEV_BYPASS=true is only permitted when APP_ENV is one of "
                f"{sorted(LOCAL_DEV_ENVS)}; got APP_ENV={self.app_env!r}."
            )
        secret = (self.rapidapi_proxy_secret or "").strip()
        if len(secret) < MIN_PROXY_SECRET_LENGTH:
            raise ValueError(
                f"RAPIDAPI_PROXY_SECRET is required outside local dev and must be at least "
                f"{MIN_PROXY_SECRET_LENGTH} characters (APP_ENV={self.app_env!r})."
            )
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
