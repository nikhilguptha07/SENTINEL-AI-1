"""Authentication and organization access control helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Protocol
from urllib.parse import urlparse
from uuid import UUID

import httpx
from fastapi import Depends, Header

from backend.app.core.config import Settings, get_settings, is_placeholder_value
from backend.app.core.errors import AppError

_MAX_BEARER_TOKEN_LENGTH = 4096


@dataclass(frozen=True, slots=True)
class AuthenticatedUser:
    """Verified caller identity extracted from a Supabase Auth JWT."""

    user_id: UUID
    email: str | None = None
    access_token: str = field(default="", repr=False)
    email_verified: bool = True


class AuthVerifier(Protocol):
    """Protocol for verifying Supabase Bearer JWTs."""

    def verify_token(self, token: str) -> AuthenticatedUser:
        """Validate ``token`` and return the authenticated user or raise ``AppError(401)``."""


class SupabaseAuthVerifier:
    """Verify Supabase Auth JWTs via Supabase's ``/auth/v1/user`` endpoint."""

    def __init__(self, settings: Settings, timeout: float = 10.0) -> None:
        self._settings = settings
        self._timeout = timeout

    def _validate_provider_config(self) -> tuple[str, str]:
        raw_url = (self._settings.supabase_url or "").strip()
        if is_placeholder_value(raw_url, ("your-project-ref", "example.com")):
            raise AppError(
                status_code=503,
                code="AUTH_NOT_CONFIGURED",
                message="Authentication provider is not configured.",
            )

        parsed = urlparse(raw_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise AppError(
                status_code=503,
                code="AUTH_NOT_CONFIGURED",
                message="Authentication provider URL is invalid.",
            )
        is_local = parsed.hostname in ("localhost", "127.0.0.1", "::1")
        if self._settings.is_production_like and parsed.scheme != "https":
            raise AppError(
                status_code=503,
                code="AUTH_NOT_CONFIGURED",
                message="Authentication provider URL must use HTTPS in staging/production.",
            )
        if parsed.scheme != "https" and not is_local:
            raise AppError(
                status_code=503,
                code="AUTH_NOT_CONFIGURED",
                message="Authentication provider URL must use HTTPS for remote hosts.",
            )

        anon_key = (self._settings.supabase_anon_key or "").strip()
        if is_placeholder_value(anon_key, ("your_supabase_anon_key",)):
            raise AppError(
                status_code=503,
                code="AUTH_NOT_CONFIGURED",
                message="Public Supabase anon key is not configured.",
            )
        return raw_url.rstrip("/"), anon_key

    @staticmethod
    def _validate_token_format(token: str) -> None:
        if not token or len(token) > _MAX_BEARER_TOKEN_LENGTH:
            raise AppError(
                status_code=401,
                code="INVALID_TOKEN",
                message="Invalid authentication token format.",
            )
        if any(ch.isspace() or ord(ch) < 32 for ch in token):
            raise AppError(
                status_code=401,
                code="INVALID_TOKEN",
                message="Invalid characters in authentication token.",
            )

    def verify_token(self, token: str) -> AuthenticatedUser:
        self._validate_token_format(token)
        base_url, api_key = self._validate_provider_config()

        url = f"{base_url}/auth/v1/user"
        headers = {
            "Authorization": f"Bearer {token}",
            "apikey": api_key,
        }
        try:
            with httpx.Client(timeout=self._timeout, follow_redirects=False) as client:
                response = client.get(url, headers=headers)
        except httpx.HTTPError:
            raise AppError(
                status_code=503,
                code="AUTH_UNAVAILABLE",
                message="Unable to reach authentication provider.",
            ) from None

        if response.status_code in (401, 403):
            raise AppError(
                status_code=401,
                code="INVALID_TOKEN",
                message="Invalid or expired authentication token.",
            )
        if response.status_code >= 300:
            raise AppError(
                status_code=503,
                code="AUTH_UNAVAILABLE",
                message="Authentication provider returned an unexpected error.",
            )

        try:
            data = response.json()
        except ValueError:
            raise AppError(
                status_code=503,
                code="AUTH_UNAVAILABLE",
                message="Authentication provider returned an invalid response.",
            ) from None

        if not isinstance(data, dict):
            raise AppError(
                status_code=503,
                code="AUTH_UNAVAILABLE",
                message="Authentication provider returned an invalid payload.",
            )

        banned_until = data.get("banned_until")
        if isinstance(banned_until, str) and banned_until.strip():
            try:
                ban_dt = datetime.fromisoformat(banned_until.replace("Z", "+00:00"))
                if ban_dt > datetime.now(timezone.utc):
                    raise AppError(
                        status_code=403,
                        code="FORBIDDEN",
                        message="User account is currently suspended.",
                    )
            except ValueError:
                raise AppError(
                    status_code=403,
                    code="FORBIDDEN",
                    message="User account is not permitted to access this resource.",
                ) from None

        raw_id = data.get("id")
        try:
            user_id = UUID(str(raw_id))
        except (ValueError, TypeError):
            raise AppError(
                status_code=401,
                code="INVALID_TOKEN",
                message="Authentication token did not contain a valid user identifier.",
            ) from None

        email_verified = bool(data.get("email_confirmed_at") or data.get("confirmed_at"))
        return AuthenticatedUser(
            user_id=user_id,
            email=data.get("email"),
            access_token=token,
            email_verified=email_verified,
        )


def get_auth_verifier(settings: Settings = Depends(get_settings)) -> AuthVerifier:
    """Provide the default Supabase JWT verifier."""
    return SupabaseAuthVerifier(settings=settings)


def extract_bearer_token(authorization: str | None) -> str:
    """Extract and validate the Bearer token from the Authorization header."""
    if not authorization:
        raise AppError(
            status_code=401,
            code="UNAUTHORIZED",
            message="Missing Authorization Bearer token.",
        )
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise AppError(
            status_code=401,
            code="INVALID_TOKEN",
            message="Authorization header must use Bearer token format.",
        )
    return parts[1].strip()


def get_current_user(
    authorization: str | None = Header(default=None, alias="Authorization"),
    verifier: AuthVerifier = Depends(get_auth_verifier),
) -> AuthenticatedUser:
    """FastAPI dependency enforcing valid Supabase Auth JWT on ``/api/v1/*`` routes."""
    token = extract_bearer_token(authorization)
    return verifier.verify_token(token)
