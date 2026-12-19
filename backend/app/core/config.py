"""Application settings loaded safely from environment variables."""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_BACKEND_ENV_FILE = Path(__file__).resolve().parents[2] / ".env"

_COMMON_PLACEHOLDER_MARKERS = ("changeme", "placeholder")


def is_placeholder_value(value: str, specific_markers: tuple[str, ...] = ()) -> bool:
    """Return True if ``value`` is empty or matches any placeholder marker case-insensitively."""
    lowered = (value or "").strip().lower()
    if not lowered:
        return True
    return any(marker in lowered for marker in (*specific_markers, *_COMMON_PLACEHOLDER_MARKERS))


def validate_production_cors_origin(origin: str) -> str | None:
    """Validate a single staging/production CORS origin URL.

    Returns an error reason string when invalid, or ``None`` when valid.
    """
    raw = (origin or "").strip()
    if not raw or raw == "*":
        return "Wildcard or empty origin is not permitted."
    if any(ch.isspace() for ch in raw):
        return f"CORS origin '{raw}' contains whitespace."
    try:
        parsed = urlparse(raw)
        port = parsed.port
    except ValueError:
        return f"CORS origin '{raw}' is malformed."
    if parsed.scheme.lower() != "https":
        return f"CORS origin '{raw}' must use HTTPS in staging/production."
    if parsed.username is not None or parsed.password is not None:
        return f"CORS origin '{raw}' must not include embedded credentials."
    if parsed.path != "":
        return f"CORS origin '{raw}' must not include a path or trailing slash."
    if parsed.params or parsed.query or parsed.fragment:
        return f"CORS origin '{raw}' must not include params, query, or fragment."
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        return f"CORS origin '{raw}' is missing a valid hostname."
    if port is not None and not (1 <= port <= 65535):
        return f"CORS origin '{raw}' contains an invalid port."
    if hostname == "localhost" or hostname.endswith(".localhost"):
        return f"CORS origin '{raw}' must not target localhost in staging/production."
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        # Regular domain name; require at least one dot for non-local HTTPS origin.
        if "." not in hostname:
            return f"CORS origin '{raw}' must be a fully qualified domain name."
        return None
    if ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_private:
        return f"CORS origin '{raw}' must not target loopback, private, or unspecified IP addresses."
    return None


def validate_production_service_url(raw_url: str, env_name: str) -> str | None:
    """Validate an HTTPS backend dependency URL in staging/production."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return None
    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return f"{env_name} is malformed."
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return f"{env_name} must use HTTPS with a valid hostname in staging/production."
    return None


class Settings(BaseSettings):
    """Runtime settings for SENTINEL AI FastAPI backend."""

    app_name: str = "sentinel-ai-backend"
    app_version: str = "0.1.0"
    app_env: str = Field(default="development", alias="APP_ENV")
    cors_origins: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173",
        alias="CORS_ORIGINS",
    )

    groq_api_key: str = Field(default="", alias="GROQ_API_KEY")
    groq_model: str = Field(default="openai/gpt-oss-120b", alias="GROQ_MODEL")
    groq_fallback_model: str = Field(default="qwen/qwen3.8-27b", alias="GROQ_FALLBACK_MODEL")
    groq_timeout_seconds: float = Field(default=10.0, alias="GROQ_TIMEOUT_SECONDS", ge=1.0, le=120.0)
    groq_max_retries: int = Field(default=0, alias="GROQ_MAX_RETRIES", ge=0, le=5)

    hindsight_api_key: str = Field(default="", alias="HINDSIGHT_API_KEY")
    hindsight_base_url: str = Field(
        default="https://api.hindsight.vectorize.io",
        alias="HINDSIGHT_BASE_URL",
    )
    # Deprecated legacy fallback env var: active tenant banks always use `sentinel-org-<organization_id>`.
    hindsight_bank_id: str = Field(default="sentinel-default-org", alias="HINDSIGHT_BANK_ID")
    hindsight_timeout_seconds: float = Field(default=8.0, alias="HINDSIGHT_TIMEOUT", ge=1.0, le=120.0)
    hindsight_max_attempts: int = Field(default=1, alias="HINDSIGHT_MAX_ATTEMPTS", ge=1, le=5)
    memory_adapter_mode: Literal["hindsight", "mock"] = Field(
        default="hindsight",
        alias="MEMORY_ADAPTER_MODE",
    )

    supabase_url: str = Field(default="", alias="SUPABASE_URL")
    supabase_anon_key: str = Field(default="", alias="SUPABASE_ANON_KEY")
    supabase_service_role_key: str = Field(default="", alias="SUPABASE_SERVICE_ROLE_KEY")
    storage_backend_mode: Literal["auto", "supabase", "memory"] = Field(
        default="auto",
        alias="STORAGE_BACKEND_MODE",
    )

    ws_heartbeat_interval_seconds: float = Field(
        default=25.0,
        alias="WS_HEARTBEAT_INTERVAL_SECONDS",
        ge=0.05,
        le=120.0,
    )
    ws_heartbeat_timeout_seconds: float = Field(
        default=60.0,
        alias="WS_HEARTBEAT_TIMEOUT_SECONDS",
        ge=0.1,
        le=300.0,
    )
    ws_revalidate_interval_seconds: float = Field(
        default=300.0,
        alias="WS_REVALIDATE_INTERVAL_SECONDS",
        ge=1.0,
        le=3600.0,
    )
    ws_max_connections_per_org: int = Field(
        default=50,
        alias="WS_MAX_CONNECTIONS_PER_ORG",
        ge=1,
        le=1000,
    )
    ws_max_total_connections: int = Field(
        default=500,
        alias="WS_MAX_TOTAL_CONNECTIONS",
        ge=1,
        le=10000,
    )

    model_config = SettingsConfigDict(
        env_file=str(_BACKEND_ENV_FILE),
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    @property
    def is_production_like(self) -> bool:
        """Return True when running in staging or production environments."""
        return self.app_env.strip().lower() in ("staging", "production")

    @property
    def cors_origin_list(self) -> list[str]:
        """Parse comma-separated CORS origins cleanly and block wildcard/invalid origins in production."""
        origins = [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]
        if self.is_production_like:
            return [origin for origin in origins if validate_production_cors_origin(origin) is None]
        return origins

    def fatal_production_config_issues(self) -> list[str]:
        """Return unsafe staging/production configuration errors that must fail startup fast."""
        if not self.is_production_like:
            return []
        issues: list[str] = []
        raw_origins = [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]
        if not raw_origins:
            issues.append("CORS_ORIGINS must specify at least one explicit HTTPS origin.")
        else:
            for origin in raw_origins:
                if origin == "*":
                    issues.append("CORS_ORIGINS must not contain wildcard '*' in staging/production.")
                    continue
                err = validate_production_cors_origin(origin)
                if err is not None:
                    issues.append(err)
        if self.storage_backend_mode == "memory":
            issues.append("STORAGE_BACKEND_MODE cannot be 'memory' in staging/production.")
        if self.memory_adapter_mode == "mock":
            issues.append("MEMORY_ADAPTER_MODE cannot be 'mock' in staging/production.")
        sb_url_err = validate_production_service_url(self.supabase_url, "SUPABASE_URL")
        if sb_url_err:
            issues.append(sb_url_err)
        hs_url_err = validate_production_service_url(self.hindsight_base_url, "HINDSIGHT_BASE_URL")
        if hs_url_err:
            issues.append(hs_url_err)
        return issues

    def production_config_issues(self) -> list[str]:
        """Return non-secret production configuration issues (empty when ready)."""
        if not self.is_production_like:
            return []
        issues = self.fatal_production_config_issues()
        if not self.supabase_auth_configured:
            issues.append("SUPABASE_URL and SUPABASE_ANON_KEY must be configured.")
        if not self.supabase_configured:
            issues.append("SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be configured.")
        if not self.hindsight_configured:
            issues.append("HINDSIGHT_API_KEY must be configured.")
        if not self.groq_configured:
            issues.append("GROQ_API_KEY must be configured.")
        return issues

    @property
    def groq_configured(self) -> bool:
        """Return True when a non-placeholder Groq API key is present."""
        return not is_placeholder_value(self.groq_api_key, ("your_groq_api_key",))

    @property
    def hindsight_configured(self) -> bool:
        """Return True when a non-placeholder Hindsight API key is present."""
        return not is_placeholder_value(self.hindsight_api_key, ("your_hindsight_api_key",))

    @property
    def supabase_auth_configured(self) -> bool:
        """Return True when Supabase URL and public anon/publishable key are configured."""
        has_url = not is_placeholder_value(self.supabase_url, ("your-project-ref", "example.com"))
        has_anon = not is_placeholder_value(
            self.supabase_anon_key,
            ("your_supabase_anon_key",),
        )
        return has_url and has_anon

    @property
    def supabase_configured(self) -> bool:
        """Return True when Supabase URL and service-role key are configured for backend DB access."""
        has_url = not is_placeholder_value(self.supabase_url, ("your-project-ref", "example.com"))
        has_service = not is_placeholder_value(
            self.supabase_service_role_key,
            ("your_supabase_service_role_key",),
        )
        return has_url and has_service


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
