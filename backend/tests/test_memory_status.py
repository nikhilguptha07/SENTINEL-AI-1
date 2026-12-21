"""Tests for read-only organization-scoped Hindsight memory-status check and API."""

from __future__ import annotations

import asyncio
import logging
import threading
import warnings
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from backend.app.api.deps import get_memory_adapter, get_repository
from backend.app.core.config import Settings, get_settings
from backend.app.core.security import AuthenticatedUser, get_current_user
from backend.app.main import create_app
from backend.app.repositories.memory_repo import InMemoryIncidentRepository
from backend.app.services.memory_adapter import HindsightMemoryAdapter, MockMemoryAdapter
from memory import FeedbackMemoryPayload
from memory.bank_status import (
    BankStatusCache,
    BankStatusCheckResult,
    _MAX_BANK_LIST_PAGES,
    _MAX_CACHE_ENTRIES,
    check_bank_exists,
)
from memory.client import HindsightMemoryClient


class _FakeBanksApi:
    def __init__(
        self,
        pages: list[object] | None = None,
        error: Exception | None = None,
        *,
        is_async: bool = True,
        on_call=None,
    ) -> None:
        self.calls: list[dict[str, object]] = []
        self._pages = pages if pages is not None else []
        self._error = error
        self._is_async = is_async
        self._on_call = on_call

    def list_banks(self, *, q: str | None = None, limit: int | None = None, offset: int | None = None):
        self.calls.append({"q": q, "limit": limit, "offset": offset})
        if self._on_call is not None:
            self._on_call(len(self.calls))
        if self._is_async:
            async def _coro():
                if self._error is not None:
                    raise self._error
                idx = (offset or 0) // (limit or 100)
                return self._pages[idx] if idx < len(self._pages) else {"banks": [], "total": 0}
            return _coro()
        if self._error is not None:
            raise self._error
        idx = (offset or 0) // (limit or 100)
        return self._pages[idx] if idx < len(self._pages) else {"banks": [], "total": 0}


class _TimeoutAwareBanksApi:
    def __init__(self, pages: list[object], *, sleep_seconds: float = 0.0, on_call=None) -> None:
        self.calls: list[dict[str, object]] = []
        self._pages = pages
        self._sleep_seconds = sleep_seconds
        self._on_call = on_call

    async def list_banks(
        self,
        *,
        q: str | None = None,
        limit: int | None = None,
        offset: int | None = None,
        _request_timeout: float | None = None,
    ):
        self.calls.append(
            {
                "q": q,
                "limit": limit,
                "offset": offset,
                "_request_timeout": _request_timeout,
            }
        )
        if self._on_call is not None:
            self._on_call(len(self.calls))
        if self._sleep_seconds > 0:
            await asyncio.sleep(self._sleep_seconds)
        idx = (offset or 0) // (limit or 100)
        return self._pages[idx] if idx < len(self._pages) else {"banks": [], "total": 0}


class _FakeProviderError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        code: str | None = None,
        reason: str | None = None,
        body: str | None = None,
        data: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.reason = reason
        self.body = body
        self.data = data


class _FakeHindsightMemoryClient(HindsightMemoryClient):
    def __init__(
        self,
        banks_api: object,
        *,
        api_key: str = "hs-live-fake-key-for-test",
        timeout: float = 8.0,
    ) -> None:
        super().__init__(
            api_key=api_key,
            base_url="https://api.hindsight.vectorize.io",
            timeout=timeout,
        )
        self._fake_sdk = SimpleNamespace(banks=banks_api)

    def get_sdk_client(self):
        return self._fake_sdk


def _make_app_client(
    repo: InMemoryIncidentRepository,
    adapter: HindsightMemoryAdapter,
    user: AuthenticatedUser | None,
    *,
    settings: Settings | None = None,
) -> TestClient:
    app = create_app()
    cfg = settings or Settings(
        _env_file=None,  # type: ignore[call-arg]
        APP_ENV="development",
        HINDSIGHT_API_KEY="hs-live-fake-key-for-test",
        HINDSIGHT_BASE_URL="https://api.hindsight.vectorize.io",
        MEMORY_ADAPTER_MODE="hindsight",
        STORAGE_BACKEND_MODE="memory",
    )
    app.dependency_overrides[get_settings] = lambda: cfg
    app.dependency_overrides[get_repository] = lambda: repo
    app.dependency_overrides[get_memory_adapter] = lambda: adapter
    if user is not None:
        app.dependency_overrides[get_current_user] = lambda: user
    return TestClient(app)


def test_memory_status_auth_tenant_isolation_and_ignores_client_bank_id(
    caplog: pytest.LogCaptureFixture,
) -> None:
    org_a = UUID("11111111-0000-4000-8000-0000000000aa")
    org_b = UUID("22222222-0000-4000-8000-0000000000bb")
    bank_a = f"sentinel-org-{org_a}"
    bank_b = f"sentinel-org-{org_b}"
    unrelated_bank = "lm-secret-other-tenant-bank-999"

    repo = InMemoryIncidentRepository()
    member_a = AuthenticatedUser(user_id=UUID("aaaa0001-0000-4000-8000-000000000001"), email="a@acme.io")
    repo.add_membership(member_a.user_id, org_a, "member")

    banks_api = _FakeBanksApi(
        pages=[
            SimpleNamespace(
                banks=[
                    SimpleNamespace(bank_id=unrelated_bank),
                    SimpleNamespace(bank_id=bank_b),
                    SimpleNamespace(bank_id=bank_a),
                ],
                total=3,
            )
        ],
        is_async=True,
    )
    cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        APP_ENV="development",
        HINDSIGHT_API_KEY="hs-live-fake-key-for-test",
        HINDSIGHT_BASE_URL="https://api.hindsight.vectorize.io",
        MEMORY_ADAPTER_MODE="hindsight",
        STORAGE_BACKEND_MODE="memory",
    )
    adapter = HindsightMemoryAdapter(
        settings=cfg,
        client=_FakeHindsightMemoryClient(banks_api),
        status_cache=BankStatusCache(ttl_seconds=60.0),
    )

    # 1. Unauthenticated request -> 401.
    unauth_client = _make_app_client(repo, adapter, None, settings=cfg)
    assert unauth_client.get(f"/api/v1/organizations/{org_a}/memory-status").status_code == 401

    # 2. Cross-org request by member of Org A targeting Org B -> 403.
    authed_client = _make_app_client(repo, adapter, member_a, settings=cfg)
    assert authed_client.get(f"/api/v1/organizations/{org_b}/memory-status").status_code == 403

    # 3. Authorized request ignoring client-supplied ?bank_id=... and never leaking other banks.
    with caplog.at_level(logging.INFO):
        res = authed_client.get(
            f"/api/v1/organizations/{org_a}/memory-status",
            params={"bank_id": bank_b},
        )
    assert res.status_code == 200, res.text
    body = res.json()
    assert set(body.keys()) == {"bank_id", "provider_key_configured", "bank_exists", "checked_at"}
    assert body["bank_id"] == bank_a
    assert body["provider_key_configured"] is True
    assert body["bank_exists"] is True
    assert bank_b not in res.text
    assert unrelated_bank not in res.text
    app_logs = "\n".join(r.getMessage() for r in caplog.records if not r.name.startswith("httpx"))
    assert unrelated_bank not in app_logs
    assert bank_b not in app_logs
    # Confirmed read-only q filter used the server-derived bank_id, never the client param.
    assert banks_api.calls == [{"q": bank_a, "limit": 100, "offset": 0}]


def test_memory_status_exact_match_prefix_case_pagination_and_ttl_cache() -> None:
    now_t = [100.0]
    cache = BankStatusCache(ttl_seconds=60.0, clock=lambda: now_t[0])
    target_bank = "sentinel-org-11111111-0000-4000-8000-0000000000aa"
    other_bank = "sentinel-org-22222222-0000-4000-8000-0000000000bb"

    # Prefix collision + casing mismatch must return False (not True).
    collision_api = _FakeBanksApi(
        pages=[
            {"banks": [{"bank_id": f"{target_bank}-extra"}, {"bank_id": target_bank.upper()}], "total": 2}
        ],
        is_async=False,
    )
    res_missing = check_bank_exists(
        target_bank,
        client=_FakeHindsightMemoryClient(collision_api),
        cache=cache,
    )
    assert res_missing.provider_key_configured is True
    assert res_missing.bank_exists is False
    assert len(collision_api.calls) == 1

    # Second call within 60s hits cache without calling list_banks again.
    now_t[0] = 159.0
    res_cached = check_bank_exists(
        target_bank,
        client=_FakeHindsightMemoryClient(collision_api),
        cache=cache,
    )
    assert res_cached.bank_exists is False
    assert res_cached.checked_at == res_missing.checked_at
    assert len(collision_api.calls) == 1

    # Separate bank_id does NOT share the cached entry for target_bank.
    other_api = _FakeBanksApi(pages=[{"banks": [{"bank_id": other_bank}], "total": 1}], is_async=False)
    res_other = check_bank_exists(
        other_bank,
        client=_FakeHindsightMemoryClient(other_api),
        cache=cache,
    )
    assert res_other.bank_exists is True
    assert len(other_api.calls) == 1

    # After 60s TTL expiry, fresh check runs and finds bank on page 2.
    now_t[0] = 161.0
    paged_api = _FakeBanksApi(
        pages=[
            {"banks": [{"bank_id": f"{target_bank}-{i}"} for i in range(100)], "total": 101},
            {"banks": [{"bank_id": target_bank}], "total": 101},
        ],
        is_async=True,
    )
    res_refreshed = check_bank_exists(
        target_bank,
        client=_FakeHindsightMemoryClient(paged_api),
        cache=cache,
    )
    assert res_refreshed.bank_exists is True
    assert len(paged_api.calls) == 2


def test_memory_status_missing_key_provider_errors_and_health_stays_env_only() -> None:
    cache = BankStatusCache(ttl_seconds=60.0)
    target_bank = "sentinel-org-33333333-0000-4000-8000-0000000000cc"

    # Missing API key returns provider_key_configured=False, bank_exists=None with 0 SDK calls.
    no_key_api = _FakeBanksApi()
    res_no_key = check_bank_exists(
        target_bank,
        client=_FakeHindsightMemoryClient(no_key_api, api_key=""),
        cache=cache,
    )
    assert res_no_key.provider_key_configured is False
    assert res_no_key.bank_exists is None
    assert no_key_api.calls == []

    # Provider error -> bank_exists=None (never misreported as False).
    err_api = _FakeBanksApi(error=RuntimeError("503 Service Unavailable"), is_async=True)
    res_err = check_bank_exists(
        target_bank,
        client=_FakeHindsightMemoryClient(err_api),
        cache=cache,
    )
    assert res_err.provider_key_configured is True
    assert res_err.bank_exists is None

    # Malformed payload & inconsistent pagination -> bank_exists=None.
    bad_payload_cache = BankStatusCache(ttl_seconds=60.0)
    bad_api = _FakeBanksApi(pages=[{"unexpected": []}], is_async=False)
    assert check_bank_exists(target_bank, client=_FakeHindsightMemoryClient(bad_api), cache=bad_payload_cache).bank_exists is None

    inconsistent_cache = BankStatusCache(ttl_seconds=60.0)
    inconsistent_api = _FakeBanksApi(pages=[{"banks": [], "total": 5}], is_async=False)
    assert (
        check_bank_exists(
            target_bank,
            client=_FakeHindsightMemoryClient(inconsistent_api),
            cache=inconsistent_cache,
        ).bank_exists
        is None
    )

    # /health stays lightweight and environment-only (never calls Hindsight list_banks).
    health_api = _FakeBanksApi()
    cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        APP_ENV="development",
        HINDSIGHT_API_KEY="hs-live-fake-key-for-test",
        HINDSIGHT_BASE_URL="https://api.hindsight.vectorize.io",
        MEMORY_ADAPTER_MODE="hindsight",
        STORAGE_BACKEND_MODE="memory",
    )
    adapter = HindsightMemoryAdapter(
        settings=cfg,
        client=_FakeHindsightMemoryClient(health_api),
        status_cache=BankStatusCache(ttl_seconds=60.0),
    )
    health_client = _make_app_client(InMemoryIncidentRepository(), adapter, None, settings=cfg)
    health_resp = health_client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["checks"]["hindsight_configured"] is True
    assert health_api.calls == []


def test_memory_status_forwards_timeout_and_enforces_pagination_deadline() -> None:
    target_bank = "sentinel-org-44444444-0000-4000-8000-0000000000dd"

    # 1. SDK-compatible list_banks receives _request_timeout bounded by client timeout.
    timeout_api = _TimeoutAwareBanksApi(pages=[{"banks": [{"bank_id": target_bank}], "total": 1}])
    res = check_bank_exists(
        target_bank,
        client=_FakeHindsightMemoryClient(timeout_api, timeout=6.5),
        cache=BankStatusCache(ttl_seconds=60.0),
        clock=lambda: 100.0,
    )
    assert res.bank_exists is True
    assert len(timeout_api.calls) == 1
    assert timeout_api.calls[0]["_request_timeout"] == pytest.approx(6.5)

    # 2. Fake without _request_timeout remains compatible.
    simple_api = _FakeBanksApi(pages=[{"banks": [{"bank_id": target_bank}], "total": 1}])
    assert (
        check_bank_exists(
            target_bank,
            client=_FakeHindsightMemoryClient(simple_api, timeout=5.0),
            cache=BankStatusCache(ttl_seconds=60.0),
        ).bank_exists
        is True
    )

    # 3. Overall pagination wall-clock deadline stops pagination and fails closed (None).
    clock_now = [10.0]

    def _advance_clock(_call_num: int) -> None:
        clock_now[0] += 5.0

    multi_pages = [
        {"banks": [{"bank_id": f"{target_bank}-other-{i}"} for i in range(100)], "total": 500}
        for _ in range(5)
    ]
    deadline_api = _TimeoutAwareBanksApi(pages=multi_pages, on_call=_advance_clock)
    deadline_res = check_bank_exists(
        target_bank,
        client=_FakeHindsightMemoryClient(deadline_api, timeout=8.0),
        cache=BankStatusCache(ttl_seconds=60.0),
        clock=lambda: clock_now[0],
        total_timeout_seconds=8.0,
    )
    assert deadline_res.bank_exists is None
    assert len(deadline_api.calls) == 2
    assert deadline_api.calls[0]["_request_timeout"] == pytest.approx(8.0)
    assert deadline_api.calls[1]["_request_timeout"] == pytest.approx(3.0)

    # 4. Async coroutine exceeding timeout fails closed to None via asyncio.wait_for.
    slow_api = _TimeoutAwareBanksApi(
        pages=[{"banks": [{"bank_id": target_bank}], "total": 1}],
        sleep_seconds=0.5,
    )
    slow_res = check_bank_exists(
        target_bank,
        client=_FakeHindsightMemoryClient(slow_api, timeout=0.05),
        cache=BankStatusCache(ttl_seconds=60.0),
        total_timeout_seconds=0.05,
    )
    assert slow_res.bank_exists is None


def test_memory_status_credential_scoped_cache_keys_and_short_unknown_ttl() -> None:
    now_t = [500.0]
    cache = BankStatusCache(ttl_seconds=60.0, unknown_ttl_seconds=5.0, clock=lambda: now_t[0])
    target_bank = "sentinel-org-55555555-0000-4000-8000-0000000000ee"
    key_one = "hs-live-secret-key-alpha-1111"
    key_two = "hs-live-secret-key-beta-2222"

    api_one = _FakeBanksApi(pages=[{"banks": [{"bank_id": target_bank}], "total": 1}])
    api_two = _FakeBanksApi(pages=[{"banks": [], "total": 0}])

    res_one = check_bank_exists(
        target_bank,
        client=_FakeHindsightMemoryClient(api_one, api_key=key_one),
        cache=cache,
    )
    assert res_one.bank_exists is True

    # Rotating API key on the same base_url + bank_id must NOT hit the previous key's cache entry.
    res_two = check_bank_exists(
        target_bank,
        client=_FakeHindsightMemoryClient(api_two, api_key=key_two),
        cache=cache,
    )
    assert res_two.bank_exists is False
    assert len(api_one.calls) == 1
    assert len(api_two.calls) == 1

    # Raw API keys must never appear anywhere in cache keys.
    serialized_keys = repr(list(cache._entries.keys()))
    assert key_one not in serialized_keys
    assert key_two not in serialized_keys

    # Transient bank_exists=None uses the shorter 5s TTL while confirmed results keep 60s.
    unknown_bank = "sentinel-org-66666666-0000-4000-8000-0000000000ff"
    err_api = _FakeBanksApi(error=RuntimeError("boom"), is_async=True)
    ok_api = _FakeBanksApi(pages=[{"banks": [{"bank_id": unknown_bank}], "total": 1}])

    res_unknown = check_bank_exists(
        unknown_bank,
        client=_FakeHindsightMemoryClient(err_api, api_key=key_one),
        cache=cache,
    )
    assert res_unknown.bank_exists is None
    now_t[0] = 504.0
    assert (
        check_bank_exists(
            unknown_bank,
            client=_FakeHindsightMemoryClient(ok_api, api_key=key_one),
            cache=cache,
        ).bank_exists
        is None
    )
    assert ok_api.calls == []

    now_t[0] = 506.0
    assert (
        check_bank_exists(
            unknown_bank,
            client=_FakeHindsightMemoryClient(ok_api, api_key=key_one),
            cache=cache,
        ).bank_exists
        is True
    )
    assert len(ok_api.calls) == 1

    # Confirmed entry for key_one is still cached at t=550 (< 560).
    now_t[0] = 550.0
    assert (
        check_bank_exists(
            target_bank,
            client=_FakeHindsightMemoryClient(api_one, api_key=key_one),
            cache=cache,
        ).bank_exists
        is True
    )
    assert len(api_one.calls) == 1


def test_memory_status_cache_eviction_at_512_entries_and_thread_safety() -> None:
    now_t = [1000.0]
    cache = BankStatusCache(
        ttl_seconds=60.0,
        unknown_ttl_seconds=5.0,
        max_entries=_MAX_CACHE_ENTRIES,
        clock=lambda: now_t[0],
    )
    base_url = "https://api.hindsight.vectorize.io"

    def _entry(bank_id: str, exists: bool | None) -> BankStatusCheckResult:
        return BankStatusCheckResult(
            bank_id=bank_id,
            provider_key_configured=True,
            bank_exists=exists,
            checked_at=datetime.now(timezone.utc),
        )

    for i in range(_MAX_CACHE_ENTRIES):
        now_t[0] = 1000.0 + (i * 0.01)
        cache.set(base_url, f"bank-{i}", _entry(f"bank-{i}", True), api_key="k1")
    assert len(cache._entries) == _MAX_CACHE_ENTRIES

    # Adding 1 more live entry evicts the oldest-expiry entry ("bank-0").
    now_t[0] = 1010.0
    cache.set(base_url, "bank-512", _entry("bank-512", True), api_key="k1")
    assert len(cache._entries) == _MAX_CACHE_ENTRIES
    assert cache.get(base_url, "bank-0", api_key="k1") is None
    assert cache.get(base_url, "bank-512", api_key="k1") is not None

    # Expired entries are purged before evicting live entries.
    now_t[0] = 1060.015  # bank-1 expired (1060.01), bank-2 still live (1060.02).
    cache.set(base_url, "bank-513", _entry("bank-513", True), api_key="k1")
    assert len(cache._entries) <= _MAX_CACHE_ENTRIES
    assert cache.get(base_url, "bank-1", api_key="k1") is None
    assert cache.get(base_url, "bank-2", api_key="k1") is not None
    assert cache.get(base_url, "bank-513", api_key="k1") is not None

    # Concurrent multi-threaded reads and writes stay bounded with zero exceptions.
    errors: list[Exception] = []
    barrier = threading.Barrier(8)

    def _worker(worker_id: int) -> None:
        try:
            barrier.wait(timeout=5)
            for j in range(120):
                b = f"concurrent-{worker_id}-{j}"
                cache.set(base_url, b, _entry(b, j % 2 == 0), api_key=f"key-{worker_id}")
                _ = cache.get(base_url, b, api_key=f"key-{worker_id}")
        except Exception as exc:  # pragma: no cover - captured for assertion
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(_worker, w) for w in range(8)]
        for fut in futures:
            fut.result()

    assert errors == []
    assert len(cache._entries) <= _MAX_CACHE_ENTRIES


def test_memory_status_more_than_10_pages_fails_closed() -> None:
    target_bank = "sentinel-org-77777777-0000-4000-8000-0000000000aa"
    pages = [
        {"banks": [{"bank_id": f"{target_bank}-collision-{p}-{i}"} for i in range(100)], "total": 1100}
        for p in range(11)
    ]
    api = _TimeoutAwareBanksApi(pages=pages)
    res = check_bank_exists(
        target_bank,
        client=_FakeHindsightMemoryClient(api),
        cache=BankStatusCache(ttl_seconds=60.0),
    )
    assert len(api.calls) == _MAX_BANK_LIST_PAGES
    assert res.bank_exists is None


def test_memory_status_mock_adapter_consistency() -> None:
    adapter = MockMemoryAdapter()
    org_id = "88888888-0000-4000-8000-0000000000bb"

    before = adapter.get_bank_status(org_id)
    assert before.provider_key_configured is False
    assert before.bank_exists is None

    adapter.retain_feedback(
        FeedbackMemoryPayload(
            incident_id="inc-1",
            feedback_id="fb-1",
            organization_id=org_id,
            service_name="billing-api",
            environment="development",
            symptoms="500 errors under peak checkout load",
            outcome="resolved",
            confirmed_root_cause="Pool exhaustion",
            successful_fix="Increased pool size",
            failed_fixes=[],
            engineer_notes="Verified in staging",
        )
    )
    after = adapter.get_bank_status(org_id)
    assert after.provider_key_configured is False
    assert after.bank_exists is None


def test_memory_status_sanitized_provider_logging_and_active_loop_guard(
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret_key = "hs-live-ultra-secret-do-not-log"
    unrelated_bank = "lm-other-tenant-secret-bank-999"
    target_bank = "sentinel-org-99999999-0000-4000-8000-0000000000cc"

    exc = _FakeProviderError(
        f"Leak attempt {secret_key} bank={unrelated_bank}",
        status=503,
        code="UPSTREAM_ERR",
        reason="Service Unavailable",
        body=f'{{"banks":["{unrelated_bank}"],"key":"{secret_key}"}}',
        data=f"data-leak-{unrelated_bank}",
    )
    err_api = _FakeBanksApi(error=exc, is_async=True)

    with caplog.at_level(logging.WARNING, logger="sentinel.memory"):
        res = check_bank_exists(
            target_bank,
            client=_FakeHindsightMemoryClient(err_api, api_key=secret_key),
            cache=BankStatusCache(ttl_seconds=60.0),
        )
    assert res.bank_exists is None
    log_text = "\n".join(r.getMessage() for r in caplog.records if r.name == "sentinel.memory")
    assert "_FakeProviderError" in log_text
    assert "status=503" in log_text
    assert "code=UPSTREAM_ERR" in log_text
    assert "reason=Service Unavailable" in log_text
    assert secret_key not in log_text
    assert unrelated_bank not in log_text
    assert "data-leak-" not in log_text

    # Calling inside an active event loop must fail closed without emitting RuntimeWarning.
    async_api = _TimeoutAwareBanksApi(pages=[{"banks": [{"bank_id": target_bank}], "total": 1}])

    async def _run_inside_loop() -> BankStatusCheckResult:
        return check_bank_exists(
            target_bank,
            client=_FakeHindsightMemoryClient(async_api, api_key=secret_key),
            cache=BankStatusCache(ttl_seconds=60.0),
        )

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)
        loop_res = asyncio.run(_run_inside_loop())

    assert loop_res.bank_exists is None
    assert async_api.calls == []
    unawaited = [w for w in caught if "was never awaited" in str(w.message)]
    assert unawaited == []
