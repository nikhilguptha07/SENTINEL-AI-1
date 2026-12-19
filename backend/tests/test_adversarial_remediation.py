"""Behavioral regression tests for Final Adversarial Review Remediation (H-01..L-12)."""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app.api.deps import get_repository
from backend.app.core.config import (
    Settings,
    get_settings,
    is_placeholder_value,
    validate_production_cors_origin,
)
from backend.app.core.errors import AppError
from backend.app.core.security import AuthenticatedUser, SupabaseAuthVerifier, get_current_user
from backend.app.main import create_app
from backend.app.repositories.memory_repo import InMemoryIncidentRepository
from backend.app.repositories.supabase_repo import SupabaseIncidentRepository
from backend.app.schemas.common import Environment, FeedbackOutcome, RetentionJobStatus, Severity
from backend.app.schemas.feedback import FeedbackCreateRequest
from backend.app.schemas.incidents import IncidentCreateRequest
from backend.app.services.groq_service import GroqIncidentAnalyzer
from backend.app.services.incident_agent import (
    IncidentAgentService,
    build_feedback_document_id,
    build_feedback_idempotency_key,
)
from backend.app.services.memory_adapter import HindsightMemoryAdapter, MockMemoryAdapter
from backend.tests.conftest import FakeGroqSDKClient
from backend.tests.test_supabase_and_edge_cases import FakeSupabaseClient
from memory import HindsightMemoryClient, MemoryOperationStatus, RetainResult
from scripts.verify_supabase import verify_authenticated_column_grants

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_incident_payload(org_id: UUID, **overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "organization_id": str(org_id),
        "title": "Checkout returning 503 after deploy",
        "service_name": "payment-service",
        "environment": "production",
        "description": "Checkout handlers fail with HTTP 503 after HikariPool saturation.",
        "error_logs": "ERROR HikariPool-1 - Connection is not available, timed out after 30000ms",
        "reported_severity": "high",
        "metadata": {"region": "ap-south-1", "version": "v2.14.3"},
    }
    base.update(overrides)
    return base


def _make_agent(repo, memory) -> IncidentAgentService:
    return IncidentAgentService(
        repository=repo,
        memory_adapter=memory,
        groq_analyzer=GroqIncidentAnalyzer(
            settings=Settings(GROQ_API_KEY="dummy-key"),
            client=FakeGroqSDKClient(),  # type: ignore[arg-type]
        ),
    )


def _setup_supabase_repo(org_id: UUID, user_id: UUID) -> tuple[FakeSupabaseClient, SupabaseIncidentRepository]:
    fake = FakeSupabaseClient()
    fake.tables["organization_members"] = [
        {
            "id": str(uuid4()),
            "organization_id": str(org_id),
            "user_id": str(user_id),
            "role": "admin",
        }
    ]
    repo = SupabaseIncidentRepository(
        settings=Settings(
            SUPABASE_URL="https://proj.supabase.co",
            SUPABASE_SERVICE_ROLE_KEY="service-role-test",
        ),
        client=fake,
    )
    return fake, repo


# ---------------------------------------------------------------------------
# H-01: Feedback retention lease correctness & atomic RPC fencing
# ---------------------------------------------------------------------------


def test_h01_lease_expiration_and_reclaim_prevents_stale_worker_writes(
    org_id: UUID,
    user_id: UUID,
) -> None:
    fake, repo = _setup_supabase_repo(org_id, user_id)
    inc = repo.create_incident(
        user_id,
        IncidentCreateRequest(**_make_incident_payload(org_id)),  # type: ignore[arg-type]
    )
    payload = FeedbackCreateRequest(
        outcome=FeedbackOutcome.RESOLVED,
        confirmed_root_cause="Unclosed DB transaction in retry path",
        successful_fix="Closed transaction context properly",
        retain_in_memory=True,
    )

    state: dict[str, object] = {"reclaimed": False, "worker_b_token": None, "job_id": None}

    class _ReclaimingMemory(MockMemoryAdapter):
        def retain_feedback(self, fb_payload, *, document_id: str | None = None):  # type: ignore[override]
            res = super().retain_feedback(fb_payload, document_id=document_id)
            if not state["reclaimed"]:
                state["reclaimed"] = True
                # Simulate Worker A stalling past lease expiry while Worker B reclaims the job.
                job_row = fake.tables["feedback_retention_jobs"][0]
                state["job_id"] = job_row["id"]
                past = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
                job_row["lease_expires_at"] = past
                reclaimed_job, token_b = repo.claim_feedback_retention_job(
                    organization_id=org_id,
                    incident_id=inc.incident_id,
                    feedback_id=UUID(job_row["feedback_id"]),
                    user_id=user_id,
                    idempotency_key=job_row["idempotency_key"],
                    hindsight_document_id=job_row["hindsight_document_id"],
                    worker_id="worker-b",
                    lease_seconds=60,
                )
                assert token_b is not None
                assert reclaimed_job.claimed_by_worker == "worker-b"
                state["worker_b_token"] = token_b
            return res

    agent = _make_agent(repo, _ReclaimingMemory())
    res_a = agent.process_feedback(inc, user_id, payload, worker_id="worker-a", lease_seconds=5)

    # Worker A MUST fail cleanly without writing memory_references or marking feedback retained!
    assert res_a.memory_retained is False
    assert res_a.memory_reference_id is None
    assert any("lease expired" in w.lower() for w in res_a.warnings)
    assert fake.tables.get("memory_references", []) == []
    assert fake.tables["incident_feedback"][0]["retained_in_memory"] is False
    assert fake.tables["feedback_retention_jobs"][0]["status"] == RetentionJobStatus.CLAIMED.value
    assert fake.tables["feedback_retention_jobs"][0]["claimed_by_worker"] == "worker-b"

    # Worker B still holds its active lease and can finalize cleanly.
    token_b = str(state["worker_b_token"])
    completed_job, mem_ref_id = repo.finalize_feedback_retention_job(
        job_id=UUID(str(state["job_id"])),
        organization_id=org_id,
        incident_id=inc.incident_id,
        feedback_id=res_a.feedback_id,
        user_id=user_id,
        claim_token=token_b,
        bank_id=f"sentinel-org-{org_id}",
        hindsight_document_id=build_feedback_document_id(res_a.feedback_id),
        verified=True,
        summary="Confirmed fix retained by worker-b",
        metadata={},
    )
    assert completed_job.status == RetentionJobStatus.COMPLETED.value
    assert mem_ref_id == build_feedback_document_id(res_a.feedback_id)
    assert len(fake.tables["memory_references"]) == 1
    assert fake.tables["incident_feedback"][0]["retained_in_memory"] is True


def test_h01_zero_row_feedback_update_rolls_back_atomically(
    org_id: UUID,
    user_id: UUID,
) -> None:
    fake, repo = _setup_supabase_repo(org_id, user_id)
    inc = repo.create_incident(
        user_id,
        IncidentCreateRequest(**_make_incident_payload(org_id)),  # type: ignore[arg-type]
    )
    fb = repo.save_feedback(
        organization_id=org_id,
        incident_id=inc.incident_id,
        user_id=user_id,
        payload=FeedbackCreateRequest(
            outcome=FeedbackOutcome.RESOLVED,
            confirmed_root_cause="Root cause",
            retain_in_memory=True,
        ),
        retained_in_memory=False,
    )
    job, token = repo.claim_feedback_retention_job(
        organization_id=org_id,
        incident_id=inc.incident_id,
        feedback_id=fb.feedback_id,
        user_id=user_id,
        idempotency_key="fb_zero_rows",
        hindsight_document_id=build_feedback_document_id(fb.feedback_id),
        worker_id="worker-1",
        lease_seconds=60,
    )
    assert token is not None
    # Simulate feedback row missing when finalization executes.
    fake.tables["incident_feedback"].clear()

    with pytest.raises(AppError) as exc:
        repo.finalize_feedback_retention_job(
            job_id=job.job_id,
            organization_id=org_id,
            incident_id=inc.incident_id,
            feedback_id=fb.feedback_id,
            user_id=user_id,
            claim_token=token,
            bank_id=f"sentinel-org-{org_id}",
            hindsight_document_id=job.hindsight_document_id,
            verified=True,
            summary="Should roll back",
        )
    assert exc.value.code == "DATABASE_RECONCILIATION_FAILED"
    assert fake.tables.get("memory_references", []) == []
    assert fake.tables["feedback_retention_jobs"][0]["status"] == RetentionJobStatus.CLAIMED.value


def test_h01_unverified_feedback_warning_does_not_claim_verified_outcome(
    org_id: UUID,
    user_id: UUID,
) -> None:
    fake, repo = _setup_supabase_repo(org_id, user_id)
    fake.rpc_errors["complete_feedback_retention_job_atomic"] = RuntimeError("db unavailable")
    inc = repo.create_incident(
        user_id,
        IncidentCreateRequest(**_make_incident_payload(org_id)),  # type: ignore[arg-type]
    )
    agent = _make_agent(repo, MockMemoryAdapter())
    res = agent.process_feedback(
        inc,
        user_id,
        FeedbackCreateRequest(
            outcome=FeedbackOutcome.UNRESOLVED,
            engineer_notes="Still investigating latency spike",
            failed_fixes=["Restarted pod"],
            retain_in_memory=True,
        ),
        worker_id="worker-1",
    )
    assert res.memory_retained is False
    assert any("unverified feedback observation retained" in w.lower() for w in res.warnings)
    assert not any("verified outcome retained" in w.lower() for w in res.warnings)


def test_h01_missing_atomic_rpc_fails_closed_without_non_atomic_writes(
    org_id: UUID,
    user_id: UUID,
) -> None:
    fake, repo = _setup_supabase_repo(org_id, user_id)
    fake.rpc_errors["complete_feedback_retention_job_atomic"] = RuntimeError(
        "PGRST202: Could not find the function public.complete_feedback_retention_job_atomic"
    )
    inc = repo.create_incident(
        user_id,
        IncidentCreateRequest(**_make_incident_payload(org_id)),  # type: ignore[arg-type]
    )
    agent = _make_agent(repo, MockMemoryAdapter())
    res = agent.process_feedback(
        inc,
        user_id,
        FeedbackCreateRequest(
            outcome=FeedbackOutcome.RESOLVED,
            confirmed_root_cause="Confirmed leak",
            retain_in_memory=True,
        ),
    )
    assert res.memory_retained is False
    assert any("0004_atomic_feedback_retention_rpc.sql" in w for w in res.warnings)
    assert fake.tables.get("memory_references", []) == []
    assert fake.tables["incident_feedback"][0]["retained_in_memory"] is False


def test_h01_fail_job_rejects_expired_lease_and_l12_null_claim_token(
    org_id: UUID,
    user_id: UUID,
) -> None:
    fake, repo = _setup_supabase_repo(org_id, user_id)
    inc = repo.create_incident(
        user_id,
        IncidentCreateRequest(**_make_incident_payload(org_id)),  # type: ignore[arg-type]
    )
    fb = repo.save_feedback(
        organization_id=org_id,
        incident_id=inc.incident_id,
        user_id=user_id,
        payload=FeedbackCreateRequest(outcome=FeedbackOutcome.UNRESOLVED, retain_in_memory=True),
        retained_in_memory=False,
    )
    job, token = repo.claim_feedback_retention_job(
        organization_id=org_id,
        incident_id=inc.incident_id,
        feedback_id=fb.feedback_id,
        user_id=user_id,
        idempotency_key="fb_expired_fail",
        hindsight_document_id=build_feedback_document_id(fb.feedback_id),
        worker_id="worker-1",
        lease_seconds=10,
    )
    assert token is not None
    # Expire lease before fail call
    future = datetime.now(timezone.utc) + timedelta(seconds=30)
    with pytest.raises(AppError) as fail_exc:
        repo.fail_feedback_retention_job(
            job_id=job.job_id,
            organization_id=org_id,
            feedback_id=fb.feedback_id,
            user_id=user_id,
            claim_token=token,
            error_message="timed out",
            now=future,
        )
    assert fail_exc.value.code == "STALE_WORKER_CLAIM"

    # L-12: reclaim when claim_token is NULL must apply `.is_("claim_token", "null")` filter
    fake.tables["feedback_retention_jobs"][0]["status"] = "retry_pending"
    fake.tables["feedback_retention_jobs"][0]["claim_token"] = None
    reclaimed, new_token = repo.claim_feedback_retention_job(
        organization_id=org_id,
        incident_id=inc.incident_id,
        feedback_id=fb.feedback_id,
        user_id=user_id,
        idempotency_key="fb_expired_fail",
        hindsight_document_id=build_feedback_document_id(fb.feedback_id),
        worker_id="worker-2",
        lease_seconds=30,
        now=future,
    )
    assert new_token is not None
    assert reclaimed.claimed_by_worker == "worker-2"


# ---------------------------------------------------------------------------
# H-02: Live backend memory references enrichment with feedback fields
# ---------------------------------------------------------------------------


def test_h02_memories_endpoint_enriches_failed_fixes_from_feedback(
    api_client: TestClient,
    org_id: UUID,
) -> None:
    inc = api_client.post("/api/v1/incidents", json=_make_incident_payload(org_id)).json()
    inc_id = inc["incident_id"]
    fb_resp = api_client.post(
        f"/api/v1/incidents/{inc_id}/feedback",
        json={
            "outcome": "resolved",
            "confirmed_root_cause": "Unclosed DB session in checkout worker",
            "successful_fix": "Released transaction context properly",
            "failed_fixes": ["Restarted pods (regressed in 4 minutes)"],
            "recommendation_helpful": True,
            "retain_in_memory": True,
        },
    )
    assert fb_resp.status_code == 201

    mem_resp = api_client.get(f"/api/v1/incidents/{inc_id}/memories")
    assert mem_resp.status_code == 200
    items = mem_resp.json()["items"]
    assert len(items) == 1
    assert items[0]["incident_id"] == inc_id
    assert items[0]["service_name"] == "payment-service"
    assert items[0]["confirmed_root_cause"] == "Unclosed DB session in checkout worker"
    assert items[0]["successful_fix"] == "Released transaction context properly"
    assert items[0]["failed_fixes"] == ["Restarted pods (regressed in 4 minutes)"]


# ---------------------------------------------------------------------------
# H-04: Timeout alignment & server-side Idempotency-Key for POST /incidents
# ---------------------------------------------------------------------------


def test_h04_timeout_alignment_and_adapter_forwarding(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HINDSIGHT_TIMEOUT", "9.5")
    monkeypatch.setenv("HINDSIGHT_MAX_ATTEMPTS", "2")
    synthetic_hindsight_key = "hsk_" + "unit_test_dummy"
    client = HindsightMemoryClient(api_key=synthetic_hindsight_key)
    assert client.timeout == 9.5
    assert client.max_attempts == 2

    adapter = HindsightMemoryAdapter(
        settings=Settings(
            HINDSIGHT_API_KEY=synthetic_hindsight_key,
            HINDSIGHT_TIMEOUT=8.0,
            HINDSIGHT_MAX_ATTEMPTS=1,
        )
    )
    assert adapter._client.timeout == 8.0
    assert adapter._client.max_attempts == 1

    render_yaml = (REPO_ROOT / "render.yaml").read_text(encoding="utf-8")
    assert "HINDSIGHT_TIMEOUT" in render_yaml
    assert "HINDSIGHT_MAX_ATTEMPTS" in render_yaml
    assert "GROQ_TIMEOUT_SECONDS" in render_yaml
    assert "GROQ_MAX_RETRIES" in render_yaml
    assert "PYTHON_VERSION" in render_yaml


def test_h04_incident_idempotency_replay_conflict_org_isolation_and_concurrency(
    api_client: TestClient,
    org_id: UUID,
    other_org_id: UUID,
    user_id: UUID,
    memory_repo: InMemoryIncidentRepository,
) -> None:
    memory_repo.add_membership(user_id, other_org_id, role="member")
    body = _make_incident_payload(org_id)

    # First call creates (201)
    r1 = api_client.post("/api/v1/incidents", json=body, headers={"Idempotency-Key": "inc-key-001"})
    assert r1.status_code == 201
    assert r1.headers.get("X-Idempotency-Replayed") is None

    # Repeat identical request replays (200) without duplicate row
    r2 = api_client.post("/api/v1/incidents", json=body, headers={"Idempotency-Key": "inc-key-001"})
    assert r2.status_code == 200
    assert r2.headers.get("X-Idempotency-Replayed") == "true"
    assert r2.json()["incident_id"] == r1.json()["incident_id"]

    # Reuse key with different payload -> 409 IDEMPOTENCY_CONFLICT
    mutated = dict(body, title="Different outage title")
    r_conflict = api_client.post(
        "/api/v1/incidents",
        json=mutated,
        headers={"Idempotency-Key": "inc-key-001"},
    )
    assert r_conflict.status_code == 409
    assert r_conflict.json()["error"]["code"] == "IDEMPOTENCY_CONFLICT"

    # Same key in a different organization creates its own independent incident
    other_body = _make_incident_payload(other_org_id)
    r_other = api_client.post(
        "/api/v1/incidents",
        json=other_body,
        headers={"Idempotency-Key": "inc-key-001"},
    )
    assert r_other.status_code == 201
    assert r_other.json()["incident_id"] != r1.json()["incident_id"]

    # Blank/invalid header -> 422
    r_bad = api_client.post("/api/v1/incidents", json=body, headers={"Idempotency-Key": "bad key!"})
    assert r_bad.status_code == 422

    # Omitting header stays backward-compatible (creates distinct incident)
    r_no_key = api_client.post("/api/v1/incidents", json=body)
    assert r_no_key.status_code == 201
    assert r_no_key.json()["incident_id"] != r1.json()["incident_id"]

    # Concurrent identical requests against Supabase RPC test double produce exactly 1 row
    fake, supa_repo = _setup_supabase_repo(org_id, user_id)
    req_model = IncidentCreateRequest(**_make_incident_payload(org_id))  # type: ignore[arg-type]

    def _create(_i: int) -> str:
        inc, _replayed = supa_repo.create_incident_idempotent(
            user_id,
            req_model,
            idempotency_key="concurrent-inc-1",
            request_fingerprint="a" * 64,
        )
        return str(inc.incident_id)

    with ThreadPoolExecutor(max_workers=6) as pool:
        ids = list(pool.map(_create, range(6)))
    assert len(set(ids)) == 1
    assert len(fake.tables["incidents"]) == 1

    # Missing 0005 RPC fails closed
    fake.rpc_errors["create_incident_idempotent"] = RuntimeError("PGRST202: Could not find the function")
    with pytest.raises(AppError) as mig_exc:
        supa_repo.create_incident_idempotent(
            user_id,
            req_model,
            idempotency_key="missing-rpc-key",
            request_fingerprint="b" * 64,
        )
    assert mig_exc.value.code == "DATABASE_MIGRATION_REQUIRED"


# ---------------------------------------------------------------------------
# M-02: Feedback idempotency includes recommendation_helpful
# ---------------------------------------------------------------------------


def test_m02_feedback_idempotency_distinguishes_recommendation_helpful(
    memory_repo: InMemoryIncidentRepository,
    org_id: UUID,
    user_id: UUID,
) -> None:
    inc = memory_repo.create_incident(
        user_id,
        IncidentCreateRequest(**_make_incident_payload(org_id)),  # type: ignore[arg-type]
    )
    p_true = FeedbackCreateRequest(
        outcome=FeedbackOutcome.RESOLVED,
        confirmed_root_cause="Pool exhausted",
        successful_fix="Raised pool size",
        recommendation_helpful=True,
        retain_in_memory=False,
    )
    p_false = p_true.model_copy(update={"recommendation_helpful": False})

    k_true = build_feedback_idempotency_key(org_id, inc.incident_id, p_true)
    k_false = build_feedback_idempotency_key(org_id, inc.incident_id, p_false)
    assert k_true != k_false

    agent = _make_agent(memory_repo, MockMemoryAdapter())
    r1 = agent.process_feedback(inc, user_id, p_true)
    r2 = agent.process_feedback(inc, user_id, p_false)
    assert r1.feedback_id != r2.feedback_id
    assert len(memory_repo.list_feedback_for_incident(inc.incident_id, user_id=user_id)) == 2


# ---------------------------------------------------------------------------
# M-06, L-07, L-10: Production config, CORS, auth case-insensitivity, docs, DI
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "origin",
    [
        "*",
        "http://app.example.com",
        "https://localhost:5173",
        "https://127.0.0.1:5173",
        "https://[::1]:5173",
        "https://0.0.0.0:5173",
        "https://app.example.com/",
        "https://app.example.com/app",
        "https://app.example.com?foo=1",
        "https://user:pass@app.example.com",
        "not a url",
        "https://intranet",
    ],
)
def test_m06_rejects_unsafe_production_cors_origins(origin: str) -> None:
    assert validate_production_cors_origin(origin) is not None


@pytest.mark.parametrize(
    "origin",
    [
        "https://app.example.com",
        "https://sentinel.company.io:8443",
    ],
)
def test_m06_accepts_valid_production_cors_origins(origin: str) -> None:
    assert validate_production_cors_origin(origin) is None


def test_m06_case_insensitive_placeholders_and_prod_fail_fast(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert is_placeholder_value("CHANGEME_SECRET") is True
    assert is_placeholder_value("My-Placeholder-Token") is True
    assert is_placeholder_value("YOUR_GROQ_API_KEY_HERE", ("your_groq_api_key",)) is True

    settings = Settings(
        APP_ENV="PRODUCTION",
        CORS_ORIGINS="https://[::1]:5173",
        GROQ_API_KEY="PLACEHOLDER",
        HINDSIGHT_API_KEY="CHANGEME",
        SUPABASE_URL="https://YOUR-PROJECT-REF.supabase.co",
        SUPABASE_ANON_KEY="CHANGEME",
        SUPABASE_SERVICE_ROLE_KEY="PLACEHOLDER",
    )
    assert settings.is_production_like is True
    assert settings.groq_configured is False
    assert settings.hindsight_configured is False
    assert settings.supabase_auth_configured is False
    assert settings.supabase_configured is False
    assert settings.cors_origin_list == []

    verifier = SupabaseAuthVerifier(
        settings=Settings(
            APP_ENV="PRODUCTION",
            SUPABASE_URL="http://demo-project.supabase.co",
            SUPABASE_ANON_KEY="public-anon-key",
        )
    )
    with pytest.raises(AppError) as auth_exc:
        verifier.verify_token("some-token")
    assert auth_exc.value.code == "AUTH_NOT_CONFIGURED"

    # Fail-fast on unsafe CORS in staging/production
    monkeypatch.setattr("backend.app.main.get_settings", lambda: settings)
    with pytest.raises(RuntimeError, match="unsafe configuration"):
        create_app()

    # Valid fatal config allows startup in production and disables docs (L-07)
    safe_prod = Settings(
        APP_ENV="production",
        CORS_ORIGINS="https://sentinel.example.com",
        STORAGE_BACKEND_MODE="supabase",
        MEMORY_ADAPTER_MODE="hindsight",
        SUPABASE_URL="https://real-proj.supabase.co",
        SUPABASE_ANON_KEY="real-anon-key",
        SUPABASE_SERVICE_ROLE_KEY="real-service-key",
        GROQ_API_KEY="gsk_real_key",
        HINDSIGHT_API_KEY="hsk_real_key",
    )
    monkeypatch.setattr("backend.app.main.get_settings", lambda: safe_prod)
    prod_app = create_app()
    assert prod_app.docs_url is None
    assert prod_app.redoc_url is None
    assert prod_app.openapi_url is None


def test_l10_health_endpoint_honors_fastapi_dependency_override() -> None:
    prod_settings = Settings(
        APP_ENV="production",
        CORS_ORIGINS="https://[::1]:5173",
        STORAGE_BACKEND_MODE="auto",
        MEMORY_ADAPTER_MODE="hindsight",
    )
    app = create_app()
    app.dependency_overrides[get_settings] = lambda: prod_settings
    client = TestClient(app)
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "degraded"
    assert resp.json()["environment"] == "production"


# ---------------------------------------------------------------------------
# M-07: Authenticated restricted-column negative verification states
# ---------------------------------------------------------------------------


def test_m07_verify_supabase_column_grant_statuses_and_no_jwt_leak() -> None:
    secret_jwt = "eyJhbGciOiJIUzI1NiJ9.synthetic-secret-jwt-value.sig"

    def _run_with_response(status_code: int, body: dict[str, object]) -> list:
        transport = httpx.MockTransport(
            lambda _req: httpx.Response(status_code=status_code, json=body)
        )
        with httpx.Client(transport=transport) as client:
            return verify_authenticated_column_grants(
                client,
                url="https://proj.supabase.co",
                anon_key="anon-key",
                member_jwt=secret_jwt,
            )

    blocked = _run_with_response(403, {"code": "42501", "message": "permission denied for table"})
    assert all(r.status == "BLOCKED_PROPERLY" for r in blocked)
    assert all(secret_jwt not in r.detail for r in blocked)

    missing = _run_with_response(200, [])
    assert all(r.status == "POLICY_MISSING" for r in missing)
    assert all(secret_jwt not in r.detail for r in missing)

    inconclusive = _run_with_response(401, {"message": "JWT expired"})
    assert all(r.status == "INCONCLUSIVE" for r in inconclusive)
    assert all(secret_jwt not in r.detail for r in inconclusive)

    with httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=[]))) as client:
        unavail = verify_authenticated_column_grants(
            client,
            url="https://proj.supabase.co",
            anon_key="anon-key",
            member_jwt="",
        )
    assert all(r.status == "UNAVAILABLE" for r in unavail)


# ---------------------------------------------------------------------------
# L-05, L-06, and M-01 / 0004 / 0005 SQL proposal checks
# ---------------------------------------------------------------------------


def test_l05_metrics_paginates_past_1000_rows(org_id: UUID, user_id: UUID) -> None:
    fake, repo = _setup_supabase_repo(org_id, user_id)
    fake.tables["incidents"] = [
        {
            "id": str(uuid4()),
            "organization_id": str(org_id),
            "status": "resolved" if i % 2 == 0 else "open",
            "reported_severity": "high",
            "classified_severity": None,
        }
        for i in range(1205)
    ]
    metrics = repo.get_metrics(org_id, user_id=user_id)
    assert metrics.total_incidents == 1205
    assert metrics.resolved_incidents == 603
    assert metrics.severity_breakdown.high == 1205


def test_l06_list_incidents_deduplicates_org_role_lookups(org_id: UUID, user_id: UUID) -> None:
    calls: list[UUID] = []

    class _CountingRepo(InMemoryIncidentRepository):
        def get_org_member_role(self, uid: UUID, oid: UUID) -> str | None:
            calls.append(oid)
            return super().get_org_member_role(uid, oid)

    repo = _CountingRepo()
    repo.add_membership(user_id, org_id, role="member")
    for idx in range(5):
        repo.create_incident(
            user_id,
            IncidentCreateRequest(
                **_make_incident_payload(org_id, title=f"Incident {idx} timeout")  # type: ignore[arg-type]
            ),
        )
    calls.clear()
    app = create_app()
    app.dependency_overrides[get_repository] = lambda: repo
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(user_id=user_id)
    client = TestClient(app)
    resp = client.get("/api/v1/incidents")
    assert resp.status_code == 200
    assert resp.json()["total"] == 5
    # 1 route-level role check + 1 repo-level defense-in-depth membership check (never scales per incident)
    assert calls.count(org_id) == 2


def test_proposed_migrations_and_policies_are_non_destructive_and_locked_down() -> None:
    rpc_0004 = (
        REPO_ROOT / "database" / "migrations" / "0004_atomic_feedback_retention_rpc.sql"
    ).read_text(encoding="utf-8").lower()
    assert "for update" in rpc_0004
    assert "set search_path = public, pg_temp" in rpc_0004
    assert "from public, anon, authenticated" in rpc_0004
    assert "to service_role" in rpc_0004
    assert "drop table" not in rpc_0004
    assert "truncate " not in rpc_0004

    idem_0005 = (
        REPO_ROOT / "database" / "migrations" / "0005_incident_idempotency_keys.sql"
    ).read_text(encoding="utf-8").lower()
    assert "unique (organization_id, idempotency_key)" in idem_0005
    assert "pg_advisory_xact_lock" in idem_0005
    assert "from public, anon, authenticated" in idem_0005
    assert "to service_role" in idem_0005
    assert "drop table" not in idem_0005
    assert "truncate " not in idem_0005

    pol_0005 = (
        REPO_ROOT / "database" / "policies" / "0005_incidents_forensic_column_grants.sql"
    ).read_text(encoding="utf-8").lower()
    assert "revoke select on table public.incidents from authenticated" in pol_0005
    grant_match = re.search(r"grant select\s*\((.*?)\)\s*on table public\.incidents to authenticated", pol_0005, re.DOTALL)
    assert grant_match is not None
    granted_cols = grant_match.group(1)
    assert "description" not in granted_cols
    assert "error_logs" not in granted_cols
