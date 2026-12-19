"""Regression tests for GET /api/v1/me organization context and POST /api/v1/messages/process."""

from __future__ import annotations

import threading
import time
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from backend.app.api.deps import get_groq_analyzer, get_memory_adapter, get_repository
from backend.app.core.config import Settings
from backend.app.core.errors import AppError
from backend.app.core.security import AuthenticatedUser, get_auth_verifier
from backend.app.main import app
from backend.app.repositories.memory_repo import InMemoryIncidentRepository
from backend.app.repositories.supabase_repo import SupabaseIncidentRepository
from backend.app.schemas.common import ActionRiskLevel, ActionSource, Severity
from backend.app.schemas.messages import MessageIntent, MessageProcessRequest
from backend.app.services.groq_service import (
    GroqAnalysisResult,
    GroqProviderError,
    StructuredActionOutput,
    StructuredHypothesisOutput,
    StructuredIncidentAnalysis,
)
from backend.app.services.incident_agent import IncidentAgentService
from backend.app.services.memory_adapter import MockMemoryAdapter
from backend.app.services.message_classifier import classify_message
from backend.app.services.message_intake import MessageIntakeService, _MessageIdempotencyStore


class _FakeAuthVerifier:
    def __init__(self, users: dict[str, AuthenticatedUser]) -> None:
        self._users = users

    def verify_token(self, token: str) -> AuthenticatedUser:
        user = self._users.get(token)
        if user is None:
            raise AppError(401, "INVALID_TOKEN", "Invalid token.")
        return user


class _CountingGroqAnalyzer:
    def __init__(self, *, fail: bool = False, delay: float = 0.0) -> None:
        self.calls = 0
        self.last_prompt_description = ""
        self._fail = fail
        self._delay = delay
        self._lock = threading.Lock()

    def analyze_incident(self, **kwargs) -> GroqAnalysisResult:
        with self._lock:
            self.calls += 1
            self.last_prompt_description = str(kwargs.get("description", ""))
        if self._delay:
            time.sleep(self._delay)
        if self._fail:
            raise GroqProviderError("Groq request timed out.", retryable=True)
        return GroqAnalysisResult(
            analysis=StructuredIncidentAnalysis(
                affected_services=[kwargs.get("service_name") or "unspecified-service"],
                severity=Severity.HIGH,
                summary="Automated synthesis completed for engineer review.",
                uncertainty_explanation="Hypotheses remain unverified until engineer confirms.",
                root_cause_hypotheses=[
                    StructuredHypothesisOutput(
                        hypothesis="Possible upstream dependency or pool saturation.",
                        confidence=0.68,
                        rationale="Matches error indicators in submitted text.",
                    )
                ],
                recommended_actions=[
                    StructuredActionOutput(
                        step=1,
                        action="Inspect service error metrics and recent deployments.",
                        risk_level=ActionRiskLevel.SAFE_READ_ONLY,
                        source=ActionSource.GROQ_REASONING,
                    )
                ],
            ),
            model_used="openai/gpt-oss-120b",
            warnings=[],
        )


def _setup_client(
    *,
    repo: InMemoryIncidentRepository,
    groq: _CountingGroqAnalyzer,
    users: dict[str, AuthenticatedUser],
) -> TestClient:
    memory = MockMemoryAdapter()
    app.dependency_overrides[get_repository] = lambda: repo
    app.dependency_overrides[get_memory_adapter] = lambda: memory
    app.dependency_overrides[get_groq_analyzer] = lambda: groq
    app.dependency_overrides[get_auth_verifier] = lambda: _FakeAuthVerifier(users)
    return TestClient(app)


def _teardown() -> None:
    app.dependency_overrides.clear()


def test_me_endpoint_distinguishes_missing_membership_and_resolved_org() -> None:
    user_no_org = AuthenticatedUser(user_id=uuid4(), email="orphan@example.com")
    user_with_orgs = AuthenticatedUser(user_id=uuid4(), email="owner@example.com")
    demo_org = UUID("550e8400-e29b-41d4-a716-446655440000")
    private_org = uuid4()

    repo = InMemoryIncidentRepository()
    repo.add_membership(user_with_orgs.user_id, demo_org, "member", name="Demo Org", is_demo=True)
    repo.add_membership(user_with_orgs.user_id, private_org, "owner", name="Private Org", is_demo=False)
    groq = _CountingGroqAnalyzer()
    client = _setup_client(
        repo=repo,
        groq=groq,
        users={"no-org": user_no_org, "has-org": user_with_orgs},
    )
    try:
        unauth = client.get("/api/v1/me")
        assert unauth.status_code == 401

        missing = client.get("/api/v1/me", headers={"Authorization": "Bearer no-org"})
        assert missing.status_code == 200
        mdata = missing.json()
        assert mdata["membership_status"] == "missing_membership"
        assert mdata["active_organization_id"] is None
        assert mdata["hindsight_bank_id"] is None
        assert mdata["organizations"] == []
        assert "organization_members" in mdata["message"]
        # Must never auto-create memberships
        assert repo.get_user_organization_ids(user_no_org.user_id) == []

        resolved = client.get("/api/v1/me", headers={"Authorization": "Bearer has-org"})
        assert resolved.status_code == 200
        rdata = resolved.json()
        assert rdata["membership_status"] == "resolved"
        assert rdata["active_organization_id"] == str(private_org)
        assert rdata["active_organization_name"] == "Private Org"
        assert rdata["role"] == "owner"
        assert rdata["hindsight_bank_id"] == f"sentinel-org-{private_org}"
        assert len(rdata["organizations"]) == 2
    finally:
        _teardown()


def test_supabase_repo_org_lookup_fallback_and_rls_fail_closed() -> None:
    user_id = uuid4()
    org_id = uuid4()
    calls: list[str] = []

    class _Query:
        def __init__(self, select_cols: str) -> None:
            self._select_cols = select_cols
            calls.append(select_cols)

        def eq(self, *_args):
            return self

        def execute(self):
            if "organizations(" in self._select_cols:
                raise RuntimeError("PGRST200: Could not find a relationship with organizations")
            return SimpleNamespace(data=[{"organization_id": str(org_id), "role": "admin"}])

    fake_client = SimpleNamespace(
        table=lambda name: SimpleNamespace(select=lambda cols: _Query(cols))
    )
    repo = SupabaseIncidentRepository(settings=Settings(_env_file=None), client=fake_client)
    orgs = repo.get_user_organizations(user_id)
    assert len(orgs) == 1
    assert orgs[0]["organization_id"] == org_id
    assert orgs[0]["role"] == "admin"
    assert orgs[0]["hindsight_bank_id"] == f"sentinel-org-{org_id}"
    assert len(calls) == 2

    # Non-embed / RLS error must fail closed with 503 instead of retrying flat query
    class _RlsFailClient:
        def table(self, _name: str):
            return SimpleNamespace(
                select=lambda _cols: SimpleNamespace(
                    eq=lambda *_a: SimpleNamespace(
                        execute=lambda: (_ for _ in ()).throw(RuntimeError("42501 permission denied"))
                    )
                )
            )

    repo_fail = SupabaseIncidentRepository(settings=Settings(_env_file=None), client=_RlsFailClient())
    with pytest.raises(AppError) as exc_info:
        repo_fail.get_user_organizations(user_id)
    assert exc_info.value.status_code == 503


@pytest.mark.parametrize(
    ("text", "expected_intent"),
    [
        ("hello there!", MessageIntent.GENERAL_CONVERSATION),
        ("Unauthorized access detected and possible data breach on auth-service", MessageIntent.SECURITY_INCIDENT),
        ("Payment API returning HTTP 503 timeouts after deploy", MessageIntent.OPERATIONAL_INCIDENT),
        ("Brute force failed login spike from suspicious IP activity", MessageIntent.SUSPICIOUS_ACTIVITY),
        ("Database container OOMKilled and HikariPool connection exhausted", MessageIntent.SYSTEM_FAILURE),
        ("New CVE-2026-12345 security advisory affects our gateway", MessageIntent.THREAT_REPORT),
    ],
)
def test_message_classifier_covers_all_core_intents(text: str, expected_intent: MessageIntent) -> None:
    result = classify_message(text)
    assert result.intent == expected_intent


def test_auto_message_pipeline_general_chat_incident_creation_idempotency_and_isolation() -> None:
    user_a = AuthenticatedUser(user_id=uuid4(), email="a@example.com")
    user_b = AuthenticatedUser(user_id=uuid4(), email="b@example.com")
    orphan = AuthenticatedUser(user_id=uuid4(), email="orphan@example.com")
    org_a = uuid4()
    org_b = uuid4()

    repo = InMemoryIncidentRepository()
    repo.add_membership(user_a.user_id, org_a, "owner")
    repo.add_membership(user_b.user_id, org_b, "owner")
    groq = _CountingGroqAnalyzer()
    client = _setup_client(
        repo=repo,
        groq=groq,
        users={"tok-a": user_a, "tok-b": user_b, "tok-orphan": orphan},
    )
    try:
        # Missing JWT -> 401
        assert client.post("/api/v1/messages/process", json={"message": "hello"}).status_code == 401

        # Missing org membership -> 403
        resp_orphan = client.post(
            "/api/v1/messages/process",
            headers={"Authorization": "Bearer tok-orphan"},
            json={"message": "payment-service returning 503"},
        )
        assert resp_orphan.status_code == 403
        assert resp_orphan.json()["error"]["code"] == "MISSING_ORGANIZATION_MEMBERSHIP"

        # Cross-org supply -> 403
        resp_xorg = client.post(
            "/api/v1/messages/process",
            headers={"Authorization": "Bearer tok-a"},
            json={"message": "hello", "organization_id": str(org_b)},
        )
        assert resp_xorg.status_code == 403

        # General conversation -> no Groq call, no incident created
        resp_chat = client.post(
            "/api/v1/messages/process",
            headers={"Authorization": "Bearer tok-a"},
            json={"message": "hi, what can you do?"},
        )
        assert resp_chat.status_code == 200
        chat = resp_chat.json()
        assert chat["intent"] == "general_conversation"
        assert chat["incident_created"] is False
        assert chat["groq_called"] is False
        assert chat["memory_retained"] is False
        assert groq.calls == 0

        # Incident message with synthetic secret -> auto-creates incident, runs Groq, redacts secret
        synthetic_secret = "gsk_" + "supersecretkey1234567890"
        idem_key = f"auto-{uuid4().hex[:12]}"
        payload = {
            "message": f"payment-service returning HTTP 503 timeout; token={synthetic_secret}",
            "environment": "production",
        }
        resp_inc = client.post(
            "/api/v1/messages/process",
            headers={"Authorization": "Bearer tok-a", "Idempotency-Key": idem_key},
            json=payload,
        )
        assert resp_inc.status_code == 200
        inc_data = resp_inc.json()
        assert inc_data["intent"] == "operational_incident"
        assert inc_data["incident_created"] is True
        assert inc_data["groq_called"] is True
        assert inc_data["memory_retained"] is False
        assert inc_data["hindsight_bank_id"] == f"sentinel-org-{org_a}"
        assert inc_data["analysis"]["root_cause_hypotheses"][0]["is_verified"] is False
        assert synthetic_secret not in inc_data["incident"]["description"]
        assert synthetic_secret not in groq.last_prompt_description
        assert groq.calls == 1
        created_id = inc_data["incident_id"]

        # Duplicate retry with same Idempotency-Key -> replayed, zero extra Groq calls
        resp_replay = client.post(
            "/api/v1/messages/process",
            headers={"Authorization": "Bearer tok-a", "Idempotency-Key": idem_key},
            json=payload,
        )
        assert resp_replay.status_code == 200
        assert resp_replay.headers.get("x-idempotency-replayed") == "true"
        assert resp_replay.json()["replayed"] is True
        assert resp_replay.json()["incident_id"] == created_id
        assert groq.calls == 1

        # Reusing same Idempotency-Key with different payload -> 409
        resp_conflict = client.post(
            "/api/v1/messages/process",
            headers={"Authorization": "Bearer tok-a", "Idempotency-Key": idem_key},
            json={"message": "different message with database outage"},
        )
        assert resp_conflict.status_code == 409

        # Same Idempotency-Key in a DIFFERENT organization is isolated
        resp_b = client.post(
            "/api/v1/messages/process",
            headers={"Authorization": "Bearer tok-b", "Idempotency-Key": idem_key},
            json=payload,
        )
        assert resp_b.status_code == 200
        assert resp_b.json()["incident_id"] != created_id

        # Follow-up message attached to incident -> preserves context, no duplicate incident, no Groq call
        resp_fu = client.post(
            "/api/v1/messages/process",
            headers={"Authorization": "Bearer tok-a"},
            json={"message": "Can you summarize what we know so far?", "incident_id": created_id},
        )
        assert resp_fu.status_code == 200
        assert resp_fu.json()["intent"] == "follow_up_message"
        assert resp_fu.json()["incident_created"] is False
        assert resp_fu.json()["groq_called"] is False

        # Incident update with new error log -> updates analysis on existing incident, no duplicate
        resp_upd = client.post(
            "/api/v1/messages/process",
            headers={"Authorization": "Bearer tok-a"},
            json={
                "message": "Update: still seeing ERROR HikariPool-1 connection timeout",
                "incident_id": created_id,
            },
        )
        assert resp_upd.status_code == 200
        assert resp_upd.json()["intent"] == "incident_update"
        assert resp_upd.json()["incident_created"] is False
        assert resp_upd.json()["incident_id"] == created_id

        # Cross-org incident_id injection -> 404
        resp_cross_inc = client.post(
            "/api/v1/messages/process",
            headers={"Authorization": "Bearer tok-b"},
            json={"message": "Update: checking status", "incident_id": created_id},
        )
        assert resp_cross_inc.status_code == 404
    finally:
        _teardown()


def test_auto_message_pipeline_handles_groq_failure_and_concurrent_dedup() -> None:
    user_id = uuid4()
    org_id = uuid4()
    repo = InMemoryIncidentRepository()
    repo.add_membership(user_id, org_id, "owner")
    memory = MockMemoryAdapter()

    # 1. Groq failure persists incident honestly with failed analysis and zero fabricated hypotheses
    failing_groq = _CountingGroqAnalyzer(fail=True)
    agent_fail = IncidentAgentService(repo, memory, failing_groq)
    intake_fail = MessageIntakeService(
        repository=repo,
        agent=agent_fail,
        settings=Settings(_env_file=None),
        idempotency_store=_MessageIdempotencyStore(),
    )
    res_fail = intake_fail.process_message(
        user_id=user_id,
        organization_id=org_id,
        role="owner",
        payload=MessageProcessRequest(message="auth-service experiencing HTTP 502 outage"),
        idempotency_key="fail-case-1",
    )
    assert res_fail.incident_created is True
    assert res_fail.analysis is not None
    assert res_fail.analysis.analysis_status == "failed"
    assert res_fail.analysis.root_cause_hypotheses == []

    # 2. Concurrent identical requests invoke Groq exactly once and share one incident_id
    slow_groq = _CountingGroqAnalyzer(delay=0.05)
    agent_slow = IncidentAgentService(repo, memory, slow_groq)
    intake_slow = MessageIntakeService(
        repository=repo,
        agent=agent_slow,
        settings=Settings(_env_file=None),
        idempotency_store=_MessageIdempotencyStore(),
    )
    req = MessageProcessRequest(message="checkout-api returning HTTP 503 timeout")
    results = []
    errors = []

    def _worker() -> None:
        try:
            results.append(
                intake_slow.process_message(
                    user_id=user_id,
                    organization_id=org_id,
                    role="owner",
                    payload=req,
                    idempotency_key="concurrent-key-1",
                )
            )
        except Exception as exc:  # pragma: no cover - assertion below catches it
            errors.append(exc)

    t1 = threading.Thread(target=_worker)
    t2 = threading.Thread(target=_worker)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert errors == []
    assert len(results) == 2
    assert results[0].incident_id == results[1].incident_id
    assert slow_groq.calls == 1
    assert sum(1 for r in results if r.replayed) == 1
