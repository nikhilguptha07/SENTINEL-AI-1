"""Hindsight Cloud client configuration, initialization, and organization-scoped bank helper."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import warnings
from typing import Any

from memory.redaction import redact_sensitive_text

logger = logging.getLogger("sentinel.memory")

DEFAULT_HINDSIGHT_BASE_URL = "https://api.hindsight.vectorize.io"
DEFAULT_HINDSIGHT_TIMEOUT = 15.0
DEFAULT_HINDSIGHT_MAX_ATTEMPTS = 2
_BANK_SEGMENT_RE = re.compile(r"[^a-zA-Z0-9_-]+")
_PLACEHOLDER_MARKERS = ("your_hindsight_api_key", "changeme", "placeholder")


def _resolve_default_timeout(timeout: float | None) -> float:
    """Resolve client timeout from argument or ``HINDSIGHT_TIMEOUT`` env var."""
    if timeout is not None:
        return float(timeout)
    raw = os.getenv("HINDSIGHT_TIMEOUT", "").strip()
    if raw:
        try:
            parsed = float(raw)
            if parsed > 0:
                return parsed
        except ValueError:
            pass
    return DEFAULT_HINDSIGHT_TIMEOUT


def _resolve_default_max_attempts(max_attempts: int | None) -> int:
    """Resolve SDK max attempts from argument or ``HINDSIGHT_MAX_ATTEMPTS`` env var."""
    if max_attempts is not None:
        return max(1, int(max_attempts))
    raw = os.getenv("HINDSIGHT_MAX_ATTEMPTS", "").strip()
    if raw:
        try:
            parsed = int(raw)
            if parsed >= 1:
                return parsed
        except ValueError:
            pass
    return DEFAULT_HINDSIGHT_MAX_ATTEMPTS


def ensure_sync_event_loop() -> None:
    """Ensure the current thread has an open event loop when not inside a running loop.

    Prevents ``RuntimeError: Event loop is closed`` and Python 3.13 deprecation
    warnings when calling synchronous ``hindsight-client`` wrappers after
    ``asyncio.run()`` or ``pytest-asyncio`` tears down a previous loop.
    """
    try:
        asyncio.get_running_loop()
        return
    except RuntimeError:
        pass

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            loop = asyncio.get_event_loop()
        if loop.is_closed():
            raise RuntimeError("Current event loop is closed")
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)


def build_org_bank_id(organization_id: str) -> str:
    """Return a deterministic, sanitized Hindsight bank_id scoped to one organization."""
    cleaned = _BANK_SEGMENT_RE.sub("-", organization_id.strip()).strip("-")
    if not cleaned:
        raise ValueError("organization_id must contain at least one alphanumeric character")
    return f"sentinel-org-{cleaned}"


def build_test_bank_id(suite_name: str = "live-test") -> str:
    """Return a dedicated non-production Hindsight bank_id for isolated integration testing."""
    cleaned = _BANK_SEGMENT_RE.sub("-", suite_name.strip()).strip("-")
    if not cleaned:
        cleaned = "live-test"
    return f"sentinel-test-{cleaned}"


def sanitize_provider_error(exc: Exception, api_key: str = "") -> str:
    """Format a provider exception message safely without leaking credentials or headers."""
    status = getattr(exc, "status", None)
    reason = getattr(exc, "reason", None)
    body = getattr(exc, "data", None) or getattr(exc, "body", None)

    if status is not None or reason is not None or body is not None:
        parts = [exc.__class__.__name__]
        if status is not None:
            parts.append(f"status={status}")
        if reason:
            parts.append(f"reason={reason}")
        if body:
            parts.append(f"detail={str(body)[:500]}")
        raw = " ".join(parts)
    else:
        msg = str(exc).strip()
        raw = f"{exc.__class__.__name__}: {msg}" if msg else exc.__class__.__name__

    if api_key:
        raw = raw.replace(api_key, "[REDACTED_HINDSIGHT_KEY]")
    return redact_sensitive_text(raw)


class HindsightMemoryClient:
    """Thin wrapper around the official ``hindsight-client`` SDK.

    Uses lazy SDK imports so offline tests and environments without live
    Hindsight credentials can import ``memory`` cleanly.
    """

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        timeout: float | None = None,
        max_attempts: int | None = None,
    ) -> None:
        resolved_key = api_key if api_key is not None else os.getenv("HINDSIGHT_API_KEY", "")
        resolved_url = (
            base_url
            if base_url is not None
            else os.getenv("HINDSIGHT_BASE_URL", DEFAULT_HINDSIGHT_BASE_URL)
        )
        self.api_key = resolved_key.strip()
        self.base_url = resolved_url.strip().rstrip("/")
        self.timeout = _resolve_default_timeout(timeout)
        self.max_attempts = _resolve_default_max_attempts(max_attempts)
        self._client: Any | None = None

    @property
    def is_configured(self) -> bool:
        """Return True when a non-placeholder Hindsight API key and base URL are present."""
        if not self.api_key or not self.base_url:
            return False
        lowered = self.api_key.lower()
        return not any(marker in lowered for marker in _PLACEHOLDER_MARKERS)

    def _has_stale_loop_session(self) -> bool:
        """Return True if a real cached SDK aiohttp session is bound to a closed loop."""
        if self._client is None:
            return False
        api_client = getattr(self._client, "_api_client", None)
        rest_client = getattr(api_client, "rest_client", None)
        pool_manager = getattr(rest_client, "_pool_manager", None)
        bound_loop = getattr(pool_manager, "_loop", None)
        return isinstance(bound_loop, asyncio.AbstractEventLoop) and bound_loop.is_closed()

    def get_sdk_client(self) -> Any:
        """Instantiate and cache the official ``Hindsight`` client on demand."""
        if self._has_stale_loop_session():
            self._client = None
        if self._client is not None:
            return self._client
        if not self.is_configured:
            raise RuntimeError(
                "Hindsight Cloud credentials are not configured (set HINDSIGHT_API_KEY)."
            )
        from hindsight_client import Hindsight

        self._client = Hindsight(
            base_url=self.base_url,
            api_key=self.api_key,
            timeout=self.timeout,
            user_agent="sentinel-ai-memory/0.1.0",
            max_attempts=self.max_attempts,
        )
        return self._client

    def close(self) -> None:
        """Close the cached Hindsight SDK client if initialized."""
        client = self._client
        self._client = None
        if client is not None and hasattr(client, "close"):
            try:
                ensure_sync_event_loop()
                client.close()
            except Exception as exc:
                logger.debug(
                    "Ignored error while closing Hindsight client: %s",
                    sanitize_provider_error(exc, self.api_key),
                )

    async def aclose(self) -> None:
        """Asynchronously close the cached Hindsight SDK client if initialized."""
        client = self._client
        self._client = None
        if client is not None and hasattr(client, "aclose"):
            try:
                await client.aclose()
            except Exception as exc:
                logger.debug(
                    "Ignored error while async-closing Hindsight client: %s",
                    sanitize_provider_error(exc, self.api_key),
                )

    def __enter__(self) -> HindsightMemoryClient:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    async def __aenter__(self) -> HindsightMemoryClient:
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        await self.aclose()


def initialize_memory_client(
    api_key: str | None = None,
    base_url: str | None = None,
    timeout: float | None = None,
    max_attempts: int | None = None,
) -> HindsightMemoryClient:
    """Factory helper for initializing ``HindsightMemoryClient`` from args or environment."""
    return HindsightMemoryClient(
        api_key=api_key,
        base_url=base_url,
        timeout=timeout,
        max_attempts=max_attempts,
    )
