"""Behavioral regression tests for Final SQL Validation Hardening."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest

from backend.app.core.config import Settings
from backend.app.core.errors import AppError
from backend.app.repositories.memory_repo import InMemoryIncidentRepository
from backend.app.repositories.supabase_repo import SupabaseIncidentRepository
from backend.app.schemas.common import FeedbackOutcome, RetentionJobStatus
from backend.app.schemas.feedback import FeedbackCreateRequest
from backend.app.schemas.incidents import IncidentCreateRequest
from backend.app.services.incident_agent import build_feedback_document_id
from backend.tests.test_supabase_and_edge_cases import FakeSupabaseClient
from scripts.verify_supabase import (
    SupabaseVerificationReport,
    check_supabase,
    verify_idempotency_table_and_grants,
    verify_rpcs_and_privileges,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _setup_supa(org_id: UUID, user_id: UUID) -> tuple[FakeSupabaseClient, SupabaseIncidentRepository]:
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


def _inc_payload(org_id: UUID, title: str = "Checkout 503 outage") -> IncidentCreateRequest:
    return IncidentCreateRequest(
        organization_id=org_id,
        title=title,
        service_name="payment-service",
        description="Checkout handlers failing with HTTP 503 errors.",
        error_logs="ERROR HikariPool-1 - Connection is not available",
        reported_severity="high",
    )


def test_clock_skew_cannot_bypass_rpc_lease_or_idempotency_ttl(
    org_id: UUID,
    user_id: UUID,
) -> None:
    fake, repo = _setup_supa(org_id, user_id)
    captured_rpc_params: list[tuple[str, dict[str, object]]] = []
    orig_rpc = fake.rpc

    def _spy_rpc(fn_name: str, params: dict[str, object]):
        captured_rpc_params.append((fn_name, dict(params)))
        return orig_rpc(fn_name, params)

    fake.rpc = _spy_rpc  # type: ignore[method-assign]

    # 1. Retention job lease expired in server time; lagging client sends stale past `now`
    inc = repo.create_incident(user_id, _inc_payload(org_id))
    fb = repo.save_feedback(
        organization_id=org_id,
        incident_id=inc.incident_id,
        user_id=user_id,
        payload=FeedbackCreateRequest(outcome=FeedbackOutcome.RESOLVED, retain_in_memory=True),
        retained_in_memory=False,
    )
    job, token = repo.claim_feedback_retention_job(
        organization_id=org_id,
        incident_id=inc.incident_id,
        feedback_id=fb.feedback_id,
        user_id=user_id,
        idempotency_key="fb_skew_key",
        hindsight_document_id=build_feedback_document_id(fb.feedback_id),
        worker_id="worker-lag",
        lease_seconds=10,
    )
    assert token is not None
    fake.tables["feedback_retention_jobs"][0]["lease_expires_at"] = (
        datetime.now(timezone.utc) - timedelta(seconds=5)
    ).isoformat()

    stale_past = datetime.now(timezone.utc) - timedelta(minutes=5)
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
            summary="Should fail under server clock",
            now=stale_past,
        )
    assert exc.value.code == "STALE_WORKER_CLAIM"
    assert "p_now" not in captured_rpc_params[-1][1]
    assert fake.tables.get("memory_references", []) == []
    assert fake.tables["incident_feedback"][0]["retained_in_memory"] is False

    # 2. Idempotency key expired in server time; lagging client sends stale past `now`
    fp = "a" * 64
    inc1, replayed1 = repo.create_incident_idempotent(
        user_id,
        _inc_payload(org_id, "First outage"),
        idempotency_key="skew-inc-key",
        request_fingerprint=fp,
    )
    assert replayed1 is False
    fake.tables["incident_idempotency_keys"][0]["expires_at"] = (
        datetime.now(timezone.utc) - timedelta(seconds=10)
    ).isoformat()

    inc2, replayed2 = repo.create_incident_idempotent(
        user_id,
        _inc_payload(org_id, "Second outage after expiry"),
        idempotency_key="skew-inc-key",
        request_fingerprint=fp,
        now=stale_past,
    )
    assert replayed2 is False
    assert inc2.incident_id != inc1.incident_id
    assert "p_now" not in captured_rpc_params[-1][1]


def test_missing_and_mismatched_existing_memory_reference_roll_back(
    org_id: UUID,
    user_id: UUID,
) -> None:
    # Supabase RPC path
    fake, repo = _setup_supa(org_id, user_id)
    inc = repo.create_incident(user_id, _inc_payload(org_id))
    fb = repo.save_feedback(
        organization_id=org_id,
        incident_id=inc.incident_id,
        user_id=user_id,
        payload=FeedbackCreateRequest(outcome=FeedbackOutcome.RESOLVED, retain_in_memory=True),
        retained_in_memory=False,
    )
    job, token = repo.claim_feedback_retention_job(
        organization_id=org_id,
        incident_id=inc.incident_id,
        feedback_id=fb.feedback_id,
        user_id=user_id,
        idempotency_key="fb_dangling_ref",
        hindsight_document_id=build_feedback_document_id(fb.feedback_id),
        worker_id="worker-1",
        lease_seconds=60,
    )
    assert token is not None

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
            summary="Should fail on missing existing ref",
            existing_memory_reference_id="sentinel-fb-deleted-ref",
        )
    assert exc.value.code == "DATABASE_RECONCILIATION_FAILED"
    assert fake.tables["incident_feedback"][0]["retained_in_memory"] is False
    assert fake.tables["feedback_retention_jobs"][0]["status"] == RetentionJobStatus.CLAIMED.value
    assert fake.tables.get("memory_references", []) == []

    # InMemory repository path parity
    mem_repo = InMemoryIncidentRepository()
    mem_repo.add_membership(user_id, org_id, role="admin")
    m_inc = mem_repo.create_incident(user_id, _inc_payload(org_id))
    m_fb = mem_repo.save_feedback(
        organization_id=org_id,
        incident_id=m_inc.incident_id,
        user_id=user_id,
        payload=FeedbackCreateRequest(outcome=FeedbackOutcome.RESOLVED, retain_in_memory=True),
        retained_in_memory=False,
    )
    m_job, m_token = mem_repo.claim_feedback_retention_job(
        organization_id=org_id,
        incident_id=m_inc.incident_id,
        feedback_id=m_fb.feedback_id,
        user_id=user_id,
        idempotency_key="fb_dangling_mem",
        hindsight_document_id=build_feedback_document_id(m_fb.feedback_id),
        worker_id="worker-1",
        lease_seconds=60,
    )
    assert m_token is not None
    with pytest.raises(AppError) as m_exc:
        mem_repo.finalize_feedback_retention_job(
            job_id=m_job.job_id,
            organization_id=org_id,
            incident_id=m_inc.incident_id,
            feedback_id=m_fb.feedback_id,
            user_id=user_id,
            claim_token=m_token,
            bank_id=f"sentinel-org-{org_id}",
            hindsight_document_id=m_job.hindsight_document_id,
            verified=True,
            summary="Should fail on missing existing ref",
            existing_memory_reference_id="missing-ref-id",
        )
    assert m_exc.value.code == "DATABASE_RECONCILIATION_FAILED"
    assert mem_repo.list_feedback_for_incident(m_inc.incident_id, user_id=user_id)[0].retained_in_memory is False


def test_structured_error_matching_and_fingerprint_validation(
    org_id: UUID,
    user_id: UUID,
) -> None:
    fake, repo = _setup_supa(org_id, user_id)

    class _StructuredPgError(Exception):
        def __init__(self, code: str, message: str) -> None:
            super().__init__(message)
            self.code = code
            self.message = message

    # Unrelated 23505 MUST NOT be misclassified as IDEMPOTENCY_CONFLICT
    fake.rpc_errors["create_incident_idempotent"] = _StructuredPgError(
        "23505", "duplicate key value violates unique constraint 'other_idx'"
    )
    with pytest.raises(AppError) as uniq_exc:
        repo.create_incident_idempotent(
            user_id,
            _inc_payload(org_id),
            idempotency_key="err-test-1",
            request_fingerprint="b" * 64,
        )
    assert uniq_exc.value.code == "DATABASE_ERROR"

    # Message containing substring "42501" under unrelated SQLSTATE XX000 must NOT return FORBIDDEN
    fake.rpc_errors["create_incident_idempotent"] = _StructuredPgError(
        "XX000", "internal failure ref=42501"
    )
    with pytest.raises(AppError) as sub_exc:
        repo.create_incident_idempotent(
            user_id,
            _inc_payload(org_id),
            idempotency_key="err-test-2",
            request_fingerprint="b" * 64,
        )
    assert sub_exc.value.code == "DATABASE_ERROR"

    # Non-hex 64-char fingerprint rejected with 422 VALIDATION_ERROR
    fake.rpc_errors.clear()
    with pytest.raises(AppError) as fp_exc:
        repo.create_incident_idempotent(
            user_id,
            _inc_payload(org_id),
            idempotency_key="err-test-3",
            request_fingerprint="z" * 64,
        )
    assert fp_exc.value.status_code == 422
    assert fp_exc.value.code == "VALIDATION_ERROR"


def test_verify_supabase_missing_jwt_requires_exit_1_when_require_live(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    incomplete_report = SupabaseVerificationReport(
        url_reachable=True,
        anon_auth_accepted=True,
        service_auth_accepted=True,
        migration_0002_present=True,
        idempotency_table_verified=True,
        required_auth_checks_missing=True,
        warnings=["Column-grant check [incidents]: UNAVAILABLE"],
    )
    monkeypatch.setattr("scripts.verify_supabase.verify_supabase_live", lambda timeout=10.0: incomplete_report)
    assert check_supabase(require_live=True) == 1
    assert check_supabase(require_live=False) == 0


def test_verify_supabase_missing_idempotency_table_missing_rpc_and_bad_privileges() -> None:
    secret_jwt = "eyJhbGciOiJIUzI1NiJ9.synthetic-member-jwt.sig"
    svc_key = "svc-key"
    anon_key = "anon-key"

    # 1. Missing idempotency table + anon allowed HTTP 200 -> failures flagged
    def _missing_table_handler(req: httpx.Request) -> httpx.Response:
        auth = req.headers.get("Authorization", "")
        if auth == f"Bearer {svc_key}":
            return httpx.Response(404, json={"code": "PGRST205", "message": "table not found"})
        if auth == f"Bearer {anon_key}":
            return httpx.Response(200, json=[])
        return httpx.Response(403, json={"code": "42501", "message": "permission denied"})

    with httpx.Client(transport=httpx.MockTransport(_missing_table_handler)) as client:
        exists, checks = verify_idempotency_table_and_grants(
            client,
            url="https://proj.supabase.co",
            anon_key=anon_key,
            service_key=svc_key,
            member_jwt=secret_jwt,
        )
    assert exists is False
    by_role = {c.role: c.status for c in checks}
    assert by_role["service_role"] == "MISSING"
    assert by_role["anon"] == "POLICY_MISSING"
    assert by_role["authenticated"] == "BLOCKED_PROPERLY"
    assert all(secret_jwt not in c.detail for c in checks)

    # 2. Missing RPC (PGRST202)
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(404, json={"code": "PGRST202", "message": "Could not find the function"})
        )
    ) as client:
        missing_rpcs = verify_rpcs_and_privileges(
            client,
            url="https://proj.supabase.co",
            anon_key=anon_key,
            service_key=svc_key,
            member_jwt=secret_jwt,
        )
    assert all(c.status == "MISSING" for c in missing_rpcs)

    # 3. Incorrect RPC privilege: anon/authenticated can invoke RPC body!
    def _over_permissive_rpc(req: httpx.Request) -> httpx.Response:
        if "complete_feedback_retention_job_atomic" in req.url.path:
            return httpx.Response(400, json={"code": "40001", "message": "STALE_WORKER_CLAIM: claim_token is required"})
        return httpx.Response(403, json={"code": "42501", "message": "FORBIDDEN: verified user and organization are required"})

    with httpx.Client(transport=httpx.MockTransport(_over_permissive_rpc)) as client:
        bad_privs = verify_rpcs_and_privileges(
            client,
            url="https://proj.supabase.co",
            anon_key=anon_key,
            service_key=svc_key,
            member_jwt=secret_jwt,
        )
    assert all(c.status == "OK" for c in bad_privs if c.role == "service_role")
    assert all(c.status == "PRIVILEGE_TOO_BROAD" for c in bad_privs if c.role in ("anon", "authenticated"))

    # 4. Proper least-privilege RPCs: service_role hits guard, anon & authenticated get permission denied
    def _secure_rpc(req: httpx.Request) -> httpx.Response:
        auth = req.headers.get("Authorization", "")
        if auth != f"Bearer {svc_key}":
            return httpx.Response(403, json={"code": "42501", "message": "permission denied for function"})
        if "complete_feedback_retention_job_atomic" in req.url.path:
            return httpx.Response(400, json={"code": "40001", "message": "STALE_WORKER_CLAIM: claim_token is required"})
        return httpx.Response(403, json={"code": "42501", "message": "FORBIDDEN: verified user and organization are required"})

    with httpx.Client(transport=httpx.MockTransport(_secure_rpc)) as client:
        ok_rpcs = verify_rpcs_and_privileges(
            client,
            url="https://proj.supabase.co",
            anon_key=anon_key,
            service_key=svc_key,
            member_jwt=secret_jwt,
        )
    assert all(c.status == "OK" for c in ok_rpcs if c.role == "service_role")
    assert all(c.status == "BLOCKED_PROPERLY" for c in ok_rpcs if c.role in ("anon", "authenticated"))
    assert all(secret_jwt not in c.detail for c in ok_rpcs)


def test_sql_proposals_use_server_clock_ref_check_and_hex_fingerprint() -> None:
    sql_0004 = (REPO_ROOT / "database" / "migrations" / "0004_atomic_feedback_retention_rpc.sql").read_text(encoding="utf-8").lower()
    assert "v_effective_now timestamptz := now();" in sql_0004
    assert "coalesce(p_now, now())" not in sql_0004
    assert "missing_memory_reference" in sql_0004

    sql_0005 = (REPO_ROOT / "database" / "migrations" / "0005_incident_idempotency_keys.sql").read_text(encoding="utf-8").lower()
    assert "v_now timestamptz := now();" in sql_0005
    assert "coalesce(p_now, now())" not in sql_0005
    assert "request_fingerprint ~ '^[0-9a-f]{64}$'" in sql_0005
    assert "invalid_fingerprint" in sql_0005
