"""Read-only Hindsight bank existence check with 60-second per-tenant TTL caching.

Strictly calls the supported read-only ``BanksApi.list_banks(q=bank_id, ...)`` SDK method.
Never creates or deletes banks, never calls retain/recall/reflect, and never returns or logs
other organizations' bank IDs.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from threading import RLock
from typing import Any

from memory.client import (
    HindsightMemoryClient,
    ensure_sync_event_loop,
)

logger = logging.getLogger("sentinel.memory")

DEFAULT_BANK_STATUS_CACHE_TTL_SECONDS = 60.0
DEFAULT_BANK_STATUS_UNKNOWN_CACHE_TTL_SECONDS = 5.0
DEFAULT_BANK_STATUS_REQUEST_TIMEOUT_SECONDS = 15.0
_MAX_CACHE_ENTRIES = 512
_BANK_LIST_PAGE_SIZE = 100
_MAX_BANK_LIST_PAGES = 10
_SAFE_CODE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SAFE_REASON_RE = re.compile(r"^[A-Za-z ]{1,64}$")


def _api_key_fingerprint(api_key: str) -> str:
    """Return a non-reversible SHA-256 hex digest for credential-scoped cache keys."""
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def _safe_error_summary(exc: Exception) -> str:
    """Format a safe log summary without upstream bodies, secrets, or bank IDs."""
    parts = [exc.__class__.__name__]
    status = getattr(exc, "status", None)
    if isinstance(status, int) and not isinstance(status, bool):
        parts.append(f"status={status}")
    code = getattr(exc, "code", None)
    if isinstance(code, str) and _SAFE_CODE_RE.fullmatch(code.strip()):
        parts.append(f"code={code.strip()}")
    reason = getattr(exc, "reason", None)
    if isinstance(reason, str):
        cleaned_reason = " ".join(reason.strip().split())
        if cleaned_reason and _SAFE_REASON_RE.fullmatch(cleaned_reason):
            parts.append(f"reason={cleaned_reason}")
    return " ".join(parts)


@dataclass(frozen=True, slots=True)
class BankStatusCheckResult:
    """Result of checking whether one exact tenant bank exists in Hindsight Cloud."""

    bank_id: str
    provider_key_configured: bool
    bank_exists: bool | None
    checked_at: datetime


@dataclass(frozen=True, slots=True)
class _CacheEntry:
    result: BankStatusCheckResult
    expires_at_monotonic: float


class BankStatusCache:
    """Thread-safe bounded TTL cache keyed by ``(base_url, api_key_sha256, bank_id)``."""

    def __init__(
        self,
        ttl_seconds: float = DEFAULT_BANK_STATUS_CACHE_TTL_SECONDS,
        unknown_ttl_seconds: float = DEFAULT_BANK_STATUS_UNKNOWN_CACHE_TTL_SECONDS,
        max_entries: int = _MAX_CACHE_ENTRIES,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl_seconds = max(0.0, float(ttl_seconds))
        self._unknown_ttl_seconds = max(0.0, float(unknown_ttl_seconds))
        self._max_entries = max(1, int(max_entries))
        self._clock = clock
        self._lock = RLock()
        self._entries: dict[tuple[str, str, str], _CacheEntry] = {}

    @staticmethod
    def _build_key(base_url: str, bank_id: str, api_key: str) -> tuple[str, str, str]:
        return (base_url.rstrip("/"), _api_key_fingerprint(api_key), bank_id)

    def get(
        self,
        base_url: str,
        bank_id: str,
        *,
        api_key: str = "",
    ) -> BankStatusCheckResult | None:
        key = self._build_key(base_url, bank_id, api_key)
        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            if now >= entry.expires_at_monotonic:
                self._entries.pop(key, None)
                return None
            return entry.result

    def set(
        self,
        base_url: str,
        bank_id: str,
        result: BankStatusCheckResult,
        *,
        api_key: str = "",
    ) -> None:
        ttl = self._ttl_seconds if result.bank_exists is not None else self._unknown_ttl_seconds
        if ttl <= 0:
            return
        key = self._build_key(base_url, bank_id, api_key)
        now = self._clock()
        with self._lock:
            if key not in self._entries and len(self._entries) >= self._max_entries:
                expired_keys = [
                    k for k, v in self._entries.items() if now >= v.expires_at_monotonic
                ]
                for expired_key in expired_keys:
                    self._entries.pop(expired_key, None)
                if len(self._entries) >= self._max_entries:
                    oldest_key = min(
                        self._entries,
                        key=lambda k: self._entries[k].expires_at_monotonic,
                    )
                    self._entries.pop(oldest_key, None)
            self._entries[key] = _CacheEntry(
                result=result,
                expires_at_monotonic=now + ttl,
            )

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


_SHARED_BANK_STATUS_CACHE = BankStatusCache(
    ttl_seconds=DEFAULT_BANK_STATUS_CACHE_TTL_SECONDS,
    unknown_ttl_seconds=DEFAULT_BANK_STATUS_UNKNOWN_CACHE_TTL_SECONDS,
)


def get_shared_bank_status_cache() -> BankStatusCache:
    """Return the process-wide bank status TTL cache."""
    return _SHARED_BANK_STATUS_CACHE


def _supports_request_timeout(fn: Callable[..., Any]) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    if "_request_timeout" in sig.parameters:
        return True
    return any(
        param.kind == inspect.Parameter.VAR_KEYWORD for param in sig.parameters.values()
    )


def _has_running_event_loop() -> bool:
    try:
        asyncio.get_running_loop()
        return True
    except RuntimeError:
        return False


def _invoke_list_banks_sync(
    sdk: Any,
    *,
    bank_id: str,
    limit: int,
    offset: int,
    request_timeout: float,
) -> Any:
    """Invoke ``sdk.banks.list_banks`` with bounded timeout handling from sync threads."""
    banks_api = getattr(sdk, "banks", None)
    list_fn = getattr(banks_api, "list_banks", None)
    if not callable(list_fn):
        raise AttributeError("Hindsight SDK client does not expose banks.list_banks().")

    # Guard before calling async functions so no coroutine is created when a loop is active.
    if inspect.iscoroutinefunction(list_fn) and _has_running_event_loop():
        raise RuntimeError(
            "Cannot run synchronous check_bank_exists() inside an active event loop."
        )

    kwargs: dict[str, Any] = {"q": bank_id, "limit": limit, "offset": offset}
    if _supports_request_timeout(list_fn):
        kwargs["_request_timeout"] = request_timeout

    result = list_fn(**kwargs)
    if not inspect.isawaitable(result):
        return result

    if _has_running_event_loop():
        if inspect.iscoroutine(result):
            result.close()
        raise RuntimeError(
            "Cannot run synchronous check_bank_exists() inside an active event loop."
        )

    ensure_sync_event_loop()
    loop = asyncio.get_event_loop()
    return loop.run_until_complete(asyncio.wait_for(result, timeout=request_timeout))


def _extract_bank_page(response: Any) -> tuple[list[Any], int | None] | None:
    """Validate and extract ``(banks, total)`` from a ``BankListResponse`` or dict."""
    if isinstance(response, dict):
        banks = response.get("banks")
        total = response.get("total")
    else:
        banks = getattr(response, "banks", None)
        total = getattr(response, "total", None)

    if not isinstance(banks, list):
        return None
    if total is not None and (isinstance(total, bool) or not isinstance(total, int) or total < 0):
        return None
    return banks, total


def _extract_item_bank_id(item: Any) -> str | None:
    raw = item.get("bank_id") if isinstance(item, dict) else getattr(item, "bank_id", None)
    return raw if isinstance(raw, str) else None


def _resolve_timeout_seconds(memory_client: HindsightMemoryClient) -> float:
    raw_timeout = getattr(memory_client, "timeout", None)
    if isinstance(raw_timeout, (int, float)) and not isinstance(raw_timeout, bool) and raw_timeout > 0:
        return float(raw_timeout)
    return DEFAULT_BANK_STATUS_REQUEST_TIMEOUT_SECONDS


def check_bank_exists(
    bank_id: str,
    client: HindsightMemoryClient | None = None,
    *,
    cache: BankStatusCache | None = None,
    clock: Callable[[], float] = time.monotonic,
    total_timeout_seconds: float | None = None,
) -> BankStatusCheckResult:
    """Check whether exact-case ``bank_id`` exists in Hindsight Cloud without exposing other banks."""
    if not bank_id or not bank_id.strip():
        raise ValueError("bank_id must be a non-empty string.")
    target_bank_id = bank_id.strip()

    owns_client = client is None
    memory_client = client or HindsightMemoryClient()
    active_cache = cache if cache is not None else _SHARED_BANK_STATUS_CACHE
    try:
        if not memory_client.is_configured:
            return BankStatusCheckResult(
                bank_id=target_bank_id,
                provider_key_configured=False,
                bank_exists=None,
                checked_at=datetime.now(timezone.utc),
            )

        cached = active_cache.get(
            memory_client.base_url,
            target_bank_id,
            api_key=memory_client.api_key,
        )
        if cached is not None:
            return cached

        checked_at = datetime.now(timezone.utc)
        bank_exists: bool | None = None
        per_request_timeout = _resolve_timeout_seconds(memory_client)
        overall_budget = (
            float(total_timeout_seconds)
            if total_timeout_seconds is not None and total_timeout_seconds > 0
            else per_request_timeout
        )
        deadline = clock() + overall_budget
        try:
            ensure_sync_event_loop()
            sdk = memory_client.get_sdk_client()
            offset = 0
            found_exact = False
            exhausted = False

            for _page in range(_MAX_BANK_LIST_PAGES):
                remaining = deadline - clock()
                if remaining <= 0:
                    logger.warning(
                        "Hindsight bank status check exceeded pagination deadline (bank_id=%s).",
                        target_bank_id,
                    )
                    exhausted = False
                    break

                page_timeout = min(per_request_timeout, remaining)
                response = _invoke_list_banks_sync(
                    sdk,
                    bank_id=target_bank_id,
                    limit=_BANK_LIST_PAGE_SIZE,
                    offset=offset,
                    request_timeout=page_timeout,
                )
                parsed = _extract_bank_page(response)
                if parsed is None:
                    logger.warning(
                        "Hindsight bank status check returned malformed payload (bank_id=%s).",
                        target_bank_id,
                    )
                    exhausted = False
                    break

                banks, total = parsed
                for item in banks:
                    if _extract_item_bank_id(item) == target_bank_id:
                        found_exact = True
                        break
                if found_exact:
                    break

                if not banks:
                    if total is None or offset >= total:
                        exhausted = True
                    break

                offset += len(banks)
                if total is not None and offset >= total:
                    exhausted = True
                    break
                if total is None and len(banks) < _BANK_LIST_PAGE_SIZE:
                    exhausted = True
                    break

            if found_exact:
                bank_exists = True
            elif exhausted:
                bank_exists = False
            else:
                bank_exists = None
        except Exception as exc:
            logger.warning(
                "Hindsight bank status check failed (bank_id=%s): %s",
                target_bank_id,
                _safe_error_summary(exc),
            )
            bank_exists = None

        result = BankStatusCheckResult(
            bank_id=target_bank_id,
            provider_key_configured=True,
            bank_exists=bank_exists,
            checked_at=checked_at,
        )
        active_cache.set(
            memory_client.base_url,
            target_bank_id,
            result,
            api_key=memory_client.api_key,
        )
        return result
    finally:
        if owns_client:
            memory_client.close()
