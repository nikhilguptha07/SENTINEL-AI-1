"""Regression tests for production rebuild hardening, leak prevention, and honest failure states."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from postgrest.exceptions import APIError

from backend.app.api.deps import get_memory_adapter, get_repository
from backend.app.core.config import Settings, get_settings
from backend.app.core.errors import AppError
from backend.app.core.logging import get_audit_logger
from backend.app.core.security import AuthenticatedUser, get_current_user
from backend.app.main import create_app
from backend.app.repositories.memory_repo import InMemoryIncidentRepository
from backend.app.repositories.supabase_repo import SupabaseIncidentRepository
from backend.app.schemas.analysis import AnalysisResponse
from backend.app.schemas.common import AnalysisStatus, Environment, Severity
from backend.app.schemas.incidents import IncidentCreateRequest
from backend.app.services.groq_service import GroqIncidentAnalyzer
from backend.app.services.incident_agent import IncidentAgentService
from backend.app.services.memory_adapter import HindsightMemoryAdapter
from backend.tests.conftest import FakeGroqSDKClient
from memory import MemoryOperationStatus, RecallResult, ReflectResult


def test_production_blocks_in_memory_storage_and_mock_memory_adapter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for env_name in (
        "SUPABASE_URL",
        "SUPABASE_ANON_KEY",
        "SUPABASE_SERVICE_ROLE_KEY",
        "GROQ_API_KEY",
        "HINDSIGHT_API_KEY",
    ):
        monkeypatch.delenv(env_name, raising=False)
    prod_settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        APP_ENV="production",
        CORS_ORIGINS="*,https://app.example.com",
        STORAGE_BACKEND_MODE="auto",
        MEMORY_ADAPTER_MODE="mock",
    )
    assert prod_settings.cors_origin_list == ["https://app.example.com"]
    issues = prod_settings.production_config_issues()
    assert any("SUPABASE" in msg for msg in issues)
    assert any("MOCK" in msg.upper() for msg in issues)
    assert any("GROQ_API_KEY" in msg for msg in issues)
    assert any("HINDSIGHT_API_KEY" in msg for msg in issues)

    with pytest.raises(AppError) as repo_exc:
        get_repository(prod_settings)
    assert repo_exc.value.status_code == 503
    assert repo_exc.value.code == "DATABASE_NOT_CONFIGURED"

    explicit_mem = prod_settings.model_copy(
        update={
            "storage_backend_mode": "memory",
            "supabase_url": "https://proj.supabase.co",
            "supabase_service_role_key": "svc-placeholder-for-test",
        }
    )
    with pytest.raises(AppError) as mem_repo_exc:
        get_repository(explicit_mem)
    assert mem_repo_exc.value.status_code == 503

    gen = get_memory_adapter(prod_settings)
    with pytest.raises(AppError) as mem_exc:
        next(gen)
    assert mem_exc.value.status_code == 503
    assert mem_exc.value.code == "MEMORY_NOT_CONFIGURED"


def test_production_health_reports_degraded_when_unconfigured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prod_settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        APP_ENV="production",
        CORS_ORIGINS="http://localhost:5173",
        STORAGE_BACKEND_MODE="auto",
        MEMORY_ADAPTER_MODE="hindsight",
    )
    assert any("localhost" in msg for msg in prod_settings.production_config_issues())
    app = create_app()
    app.dependency_overrides[get_settings] = lambda: prod_settings
    monkeypatch.setattr("backend.app.api.health.get_settings", lambda: prod_settings)

    client = TestClient(app)
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "degraded"
    assert resp.json()["environment"] == "production"


def test_request_id_sanitization_and_security_headers(api_client: TestClient) -> None:
    bad_resp = api_client.get(
        "/api/v1/incidents",
        headers={"X-Request-ID": "bad id; injected=true"},
    )
    assert bad_resp.status_code == 200
    assert bad_resp.headers["X-Request-ID"].startswith("req_")
    assert bad_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert bad_resp.headers["X-Frame-Options"] == "DENY"
    assert bad_resp.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert bad_resp.headers["Cache-Control"] == "no-store"

    good_resp = api_client.get(
        "/health",
        headers={"X-Request-ID": "trace-abc_123.4"},
    )
    assert good_resp.status_code == 200
    assert good_resp.headers["X-Request-ID"] == "trace-abc_123.4"
    assert good_resp.headers["X-Content-Type-Options"] == "nosniff"


def test_supabase_save_analysis_empty_insert_raises_503() -> None:
    class _EmptyInsertResult:
        data: list[dict] = []

    class _FakeQuery:
        def __init__(self, table_name: str) -> None:
            self._table = table_name

        def select(self, *_args, **_kwargs):
            return self

        def eq(self, *_args, **_kwargs):
            return self

        def in_(self, *_args, **_kwargs):
            return self

        def limit(self, *_args, **_kwargs):
            return self

        def insert(self, *_args, **_kwargs):
            return self

        def execute(self):
            if self._table == "organization_members":
                return type("Res", (), {"data": [{"role": "member"}]})()
            if self._table == "incidents":
                return type(
                    "Res",
                    (),
                    {
                        "data": [
                            {
                                "id": str(inc_id),
                                "organization_id": str(org_id),
                                "created_by": str(user_id),
                                "title": "DB pool timeout",
                                "service_name": "payment-service",
                                "environment": "production",
                                "description": "Checkout failing with 503 errors.",
                                "error_logs": "ERROR HikariPool timeout",
                                "reported_severity": "high",
                                "classified_severity": None,
                                "status": "open",
                                "metadata": {},
                                "created_at": "2026-12-16T05:30:00Z",
                                "updated_at": "2026-12-16T05:30:00Z",
                            }
                        ]
                    },
                )()
            return _EmptyInsertResult()

    class _FakeClient:
        def table(self, name: str) -> _FakeQuery:
            return _FakeQuery(name)

    org_id = UUID("550e8400-e29b-41d4-a716-446655440000")
    user_id = UUID("11111111-2222-3333-4444-555555555555")
    inc_id = uuid4()
    repo = SupabaseIncidentRepository(
        settings=Settings(
            SUPABASE_URL="https://proj.supabase.co",
            SUPABASE_SERVICE_ROLE_KEY="dummy-svc-key",
        ),
        client=_FakeClient(),
    )
    analysis = AnalysisResponse(
        analysis_id=uuid4(),
        incident_id=inc_id,
        severity=Severity.HIGH,
        summary="Test summary",
        memory_enabled=False,
        analysis_status=AnalysisStatus.COMPLETED,
        created_at=datetime.now(timezone.utc),
    )

    with pytest.raises(AppError) as exc:
        repo.save_analysis(org_id, analysis, user_id=user_id)
    assert exc.value.status_code == 503
    assert exc.value.code == "DATABASE_ERROR"
    assert exc.value.message == "Incident analysis persistence returned no record."


def _make_save_analysis_fixture(
    *,
    insert_error: Exception | None = None,
    return_empty: bool = False,
) -> tuple[SupabaseIncidentRepository, UUID, UUID, UUID, list[dict]]:
    org_id = UUID("550e8400-e29b-41d4-a716-446655440000")
    user_id = UUID("11111111-2222-3333-4444-555555555555")
    inc_id = uuid4()
    captured_payloads: list[dict] = []

    class _FakeQuery:
        def __init__(self, table_name: str) -> None:
            self._table = table_name
            self._insert_payload: dict | None = None

        def select(self, *_args, **_kwargs):
            return self

        def eq(self, *_args, **_kwargs):
            return self

        def in_(self, *_args, **_kwargs):
            return self

        def limit(self, *_args, **_kwargs):
            return self

        def insert(self, payload: dict, *_args, **_kwargs):
            self._insert_payload = payload
            captured_payloads.append(payload)
            return self

        def execute(self):
            if self._table == "organization_members":
                return type("Res", (), {"data": [{"role": "member"}]})()
            if self._table == "incidents":
                return type(
                    "Res",
                    (),
                    {
                        "data": [
                            {
                                "id": str(inc_id),
                                "organization_id": str(org_id),
                                "created_by": str(user_id),
                                "title": "DB pool timeout",
                                "service_name": "payment-service",
                                "environment": "production",
                                "description": "Checkout failing with 503 errors.",
                                "error_logs": "ERROR HikariPool timeout",
                                "reported_severity": "high",
                                "classified_severity": None,
                                "status": "open",
                                "metadata": {},
                                "created_at": "2026-12-16T05:30:00Z",
                                "updated_at": "2026-12-16T05:30:00Z",
                            }
                        ]
                    },
                )()
            if self._table == "incident_analyses":
                if insert_error is not None:
                    raise insert_error
                if return_empty:
                    return type("Res", (), {"data": []})()
                assert self._insert_payload is not None
                return type("Res", (), {"data": [dict(self._insert_payload)]})()
            raise AssertionError(f"Unexpected table access: {self._table}")

    class _FakeClient:
        def table(self, name: str) -> _FakeQuery:
            return _FakeQuery(name)

    repo = SupabaseIncidentRepository(
        settings=Settings(
            _env_file=None,  # type: ignore[call-arg]
            SUPABASE_URL="https://proj.supabase.co",
            SUPABASE_SERVICE_ROLE_KEY="dummy-svc-key",
        ),
        client=_FakeClient(),
    )
    return repo, org_id, user_id, inc_id, captured_payloads


def test_supabase_save_analysis_success_returns_persisted_analysis() -> None:
    repo, org_id, user_id, inc_id, captured = _make_save_analysis_fixture()
    analysis_id = uuid4()
    created_at = datetime(2026, 12, 19, 14, 0, tzinfo=timezone.utc)
    analysis = AnalysisResponse(
        analysis_id=analysis_id,
        incident_id=inc_id,
        severity=Severity.HIGH,
        summary="Pool exhaustion detected on checkout service.",
        memory_enabled=True,
        analysis_status=AnalysisStatus.DEGRADED_NO_MEMORY,
        warnings=["Memory unavailable."],
        model_used="openai/gpt-oss-120b",
        created_at=created_at,
    )

    saved = repo.save_analysis(org_id, analysis, user_id=user_id)

    assert len(captured) == 1
    row = captured[0]
    assert set(row.keys()) == {
        "id",
        "incident_id",
        "organization_id",
        "severity",
        "summary",
        "root_cause_hypotheses",
        "recommended_actions",
        "recalled_memories",
        "evidence_references",
        "memory_enabled",
        "analysis_status",
        "warnings",
        "model_used",
        "created_at",
    }
    assert row["id"] == str(analysis_id)
    assert row["incident_id"] == str(inc_id)
    assert row["organization_id"] == str(org_id)
    assert row["severity"] == "high"
    assert row["analysis_status"] == "degraded_no_memory"
    assert row["memory_enabled"] is True
    assert row["model_used"] == "openai/gpt-oss-120b"
    assert saved.analysis_id == analysis_id
    assert saved.incident_id == inc_id
    assert saved.severity == Severity.HIGH.value
    assert saved.analysis_status == AnalysisStatus.DEGRADED_NO_MEMORY.value
    assert saved.warnings == ["Memory unavailable."]


def test_supabase_save_analysis_serializes_enum_analysis_status() -> None:
    repo, org_id, user_id, inc_id, captured = _make_save_analysis_fixture()
    analysis = AnalysisResponse(
        analysis_id=uuid4(),
        incident_id=inc_id,
        severity=Severity.HIGH,
        summary="Enum serialization check.",
        memory_enabled=True,
        analysis_status=AnalysisStatus.COMPLETED,
        created_at=datetime.now(timezone.utc),
    ).model_copy(
        update={
            "severity": Severity.CRITICAL,
            "analysis_status": AnalysisStatus.DEGRADED_NO_MEMORY,
        }
    )

    saved = repo.save_analysis(org_id, analysis, user_id=user_id)

    assert len(captured) == 1
    assert captured[0]["severity"] == "critical"
    assert captured[0]["analysis_status"] == "degraded_no_memory"
    assert "AnalysisStatus." not in captured[0]["analysis_status"]
    assert saved.severity == Severity.CRITICAL.value
    assert saved.analysis_status == AnalysisStatus.DEGRADED_NO_MEMORY.value


def test_supabase_save_analysis_logs_structured_pg_api_error() -> None:
    synthetic_secret = "gsk_" + "synthetic0123456789abcdefghijkl"
    long_detail = ("constraint context " * 18) + f"token={synthetic_secret} check=chk_analyses_status"
    pg_error = APIError(
        {
            "code": "23514",
            "message": 'new row for relation "incident_analyses" violates check constraint',
            "details": long_detail,
        }
    )
    repo, org_id, user_id, inc_id, _captured = _make_save_analysis_fixture(insert_error=pg_error)
    analysis = AnalysisResponse(
        analysis_id=uuid4(),
        incident_id=inc_id,
        severity=Severity.HIGH,
        summary="PG APIError logging check.",
        memory_enabled=False,
        analysis_status=AnalysisStatus.COMPLETED,
        created_at=datetime.now(timezone.utc),
    )

    records: list[str] = []

    class _CaptureHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record.getMessage())

    audit_logger = get_audit_logger()
    handler = _CaptureHandler()
    audit_logger.addHandler(handler)
    try:
        with pytest.raises(AppError) as exc:
            repo.save_analysis(org_id, analysis, user_id=user_id)
    finally:
        audit_logger.removeHandler(handler)

    assert exc.value.status_code == 503
    assert exc.value.code == "DATABASE_ERROR"
    assert exc.value.message == "Failed to persist incident analysis."

    assert len(records) == 1
    payload = json.loads(records[0])
    assert payload["event"] == "database.error"
    assert payload["operation"] == "save_analysis"
    assert payload["error_type"] == "APIError"
    assert payload["error_code"] == "23514"
    assert "violates check constraint" in payload["error_message"]
    assert "chk_analyses_status" in payload["error_message"]
    assert synthetic_secret not in records[0]


def test_hindsight_adapter_close_ownership_semantics(monkeypatch: pytest.MonkeyPatch) -> None:
    closed_flags: list[str] = []

    class _StubClient:
        def __init__(self, label: str) -> None:
            self.label = label
            self.is_configured = False

        def close(self) -> None:
            closed_flags.append(self.label)

    # Owned client via get_memory_adapter generator closes automatically
    monkeypatch.setattr(
        "backend.app.services.memory_adapter.HindsightMemoryClient",
        lambda **_kwargs: _StubClient("owned"),
    )
    dev_settings = Settings(APP_ENV="development", MEMORY_ADAPTER_MODE="hindsight")
    gen = get_memory_adapter(dev_settings)
    adapter = next(gen)
    assert isinstance(adapter, HindsightMemoryAdapter)
    with pytest.raises(StopIteration):
        next(gen)
    assert closed_flags == ["owned"]

    # Caller-injected client must NOT be closed by adapter.close()
    injected = _StubClient("injected")
    injected_adapter = HindsightMemoryAdapter(settings=dev_settings, client=injected)  # type: ignore[arg-type]
    injected_adapter.close()
    assert closed_flags == ["owned"]


def test_incident_memories_refresh_reports_unavailable_statuses(
    org_id: UUID,
    user_id: UUID,
    test_settings: Settings,
) -> None:
    class _UnavailableMemoryAdapter:
        def bank_id_for_org(self, organization_id: str) -> str:
            return f"sentinel-org-{organization_id}"

        def recall(self, query):
            return RecallResult(
                status=MemoryOperationStatus.UNAVAILABLE,
                bank_id=self.bank_id_for_org(query.organization_id),
                memories=[],
                warnings=["Hindsight recall unavailable"],
            )

        def reflect(self, query):
            return ReflectResult(
                status=MemoryOperationStatus.UNAVAILABLE,
                bank_id=self.bank_id_for_org(query.organization_id),
                insight_text=None,
                warnings=["Hindsight reflect unavailable"],
            )

        def retain_feedback(self, payload, *, document_id=None):
            raise NotImplementedError

    repo = InMemoryIncidentRepository()
    repo.add_membership(user_id, org_id)
    incident = repo.create_incident(
        user_id,
        IncidentCreateRequest(
            organization_id=org_id,
            title="Checkout API returning 503",
            service_name="payment-service",
            environment=Environment.PRODUCTION,
            description="Checkout failing under traffic surge.",
            error_logs="ERROR HikariPool timeout",
        ),
    )

    agent = IncidentAgentService(
        repository=repo,
        memory_adapter=_UnavailableMemoryAdapter(),  # type: ignore[arg-type]
        groq_analyzer=GroqIncidentAnalyzer(settings=test_settings, client=FakeGroqSDKClient()),  # type: ignore[arg-type]
    )
    res = agent.get_incident_memories(incident, user_id=user_id, refresh=True)
    assert res.live_recall_status == "unavailable"
    assert res.live_reflect_status == "unavailable"
    assert res.live_recall == []
    assert res.live_reflect is None
    assert len(res.warnings) == 2

    # Ensure FastAPI route returns those status fields over HTTP as well
    app = create_app()
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(user_id=user_id)
    app.dependency_overrides[get_repository] = lambda: repo
    app.dependency_overrides[get_memory_adapter] = lambda: _UnavailableMemoryAdapter()
    http_res = TestClient(app).get(f"/api/v1/incidents/{incident.incident_id}/memories?refresh=true")
    assert http_res.status_code == 200
    body = http_res.json()
    assert body["live_recall_status"] == "unavailable"
    assert body["live_reflect_status"] == "unavailable"


def test_retention_job_cas_query_includes_attempt_count() -> None:
    recorded_eqs: list[tuple[str, object]] = []

    class _CasQuery:
        def update(self, _payload):
            return self

        def eq(self, col: str, val: object):
            recorded_eqs.append((col, val))
            return self

        def is_(self, col: str, val: object):
            recorded_eqs.append((f"is:{col}", val))
            return self

        def execute(self):
            return type("Res", (), {"data": []})()

    class _CasClient:
        def table(self, _name: str):
            return _CasQuery()

    org_id = UUID("550e8400-e29b-41d4-a716-446655440000")
    inc_id = uuid4()
    fb_id = uuid4()
    repo = SupabaseIncidentRepository(
        settings=Settings(
            SUPABASE_URL="https://proj.supabase.co",
            SUPABASE_SERVICE_ROLE_KEY="dummy-svc-key",
        ),
        client=_CasClient(),
    )
    from backend.app.schemas.common import RetentionJobStatus
    from backend.app.schemas.feedback import FeedbackRetentionJob

    now = datetime.now(timezone.utc)
    job = FeedbackRetentionJob(
        job_id=uuid4(),
        organization_id=org_id,
        incident_id=inc_id,
        feedback_id=fb_id,
        idempotency_key="fb_key_1",
        hindsight_document_id=f"sentinel-fb-{fb_id}",
        status=RetentionJobStatus.RETRY_PENDING,
        attempt_count=2,
        created_at=now,
        updated_at=now,
    )
    # Bypass _fetch_retention_job after CAS miss
    repo._fetch_retention_job = lambda **_kw: job  # type: ignore[method-assign]
    updated, token = repo._claim_existing_retention_job(
        client=_CasClient(),
        job=job,
        organization_id=org_id,
        feedback_id=fb_id,
        idempotency_key="fb_key_1",
        worker_id="worker_b",
        lease_until=now.isoformat(),
        now_iso=now.isoformat(),
        current_time=now,
    )
    assert token is None
    assert updated.job_id == job.job_id
    assert ("attempt_count", 2) in recorded_eqs
