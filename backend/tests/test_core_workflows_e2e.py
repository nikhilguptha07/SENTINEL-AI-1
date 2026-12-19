"""End-to-end offline integration tests for Submit Incident, Analysis, and Engineer Feedback."""

from __future__ import annotations

import asyncio
from uuid import uuid4

from fastapi.testclient import TestClient

from backend.app.api.deps import get_groq_analyzer, get_memory_adapter, get_repository
from backend.app.core.config import Settings, get_settings
from backend.app.core.errors import AppError
from backend.app.core.security import AuthenticatedUser, get_auth_verifier
from backend.app.main import create_app
from backend.app.repositories.memory_repo import InMemoryIncidentRepository
from backend.app.schemas.common import ActionRiskLevel, ActionSource, Severity
from backend.app.services.groq_service import (
    GroqAnalysisResult,
    GroqProviderError,
    StructuredActionOutput,
    StructuredHypothesisOutput,
    StructuredIncidentAnalysis,
)
from backend.app.services.memory_adapter import MockMemoryAdapter
from backend.app.services.ws_manager import IncidentWebSocketManager, get_ws_manager
from memory import MemoryOperationStatus, RecallResult, ReflectResult, RetainResult


class _FakeAuthVerifier:
    def __init__(self, users: dict[str, AuthenticatedUser]) -> None:
        self._users = users

    def verify_token(self, token: str) -> AuthenticatedUser:
        user = self._users.get(token)
        if user is None:
            raise AppError(401, "INVALID_TOKEN", "Invalid token.")
        return user


class _ConfigurableGroq:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.calls = 0

    def analyze_incident(self, **kwargs) -> GroqAnalysisResult:
        self.calls += 1
        if self.fail:
            raise GroqProviderError("Groq upstream timeout.", retryable=True)
        return GroqAnalysisResult(
            analysis=StructuredIncidentAnalysis(
                affected_services=[kwargs.get("service_name") or "payment-service"],
                severity=Severity.CRITICAL,
                summary="High-confidence pool exhaustion hypothesis.",
                uncertainty_explanation="Verify live DB wait queue before changing pool limits.",
                root_cause_hypotheses=[
                    StructuredHypothesisOutput(
                        hypothesis="Connection pool exhausted by slow checkout queries.",
                        confidence=0.81,
                        rationale="Matches HikariPool timeout signature in logs.",
                    )
                ],
                recommended_actions=[
                    StructuredActionOutput(
                        step=1,
                        action="Inspect pg_stat_activity and HikariPool wait counts.",
                        risk_level=ActionRiskLevel.SAFE_READ_ONLY,
                        source=ActionSource.GROQ_REASONING,
                    )
                ],
            ),
            model_used="openai/gpt-oss-120b",
            warnings=[],
        )


class _FailingMemoryAdapter(MockMemoryAdapter):
    def __init__(self, *, fail_recall: bool = False, fail_retain: bool = False) -> None:
        super().__init__()
        self.fail_recall = fail_recall
        self.fail_retain = fail_retain

    def recall(self, query):
        if self.fail_recall:
            return RecallResult(
                status=MemoryOperationStatus.UNAVAILABLE,
                bank_id=self.bank_id_for_org(query.organization_id),
                memories=[],
                warnings=["Hindsight Cloud recall unavailable (test simulation)."],
            )
        return super().recall(query)

    def reflect(self, query):
        if self.fail_recall:
            return ReflectResult(
                status=MemoryOperationStatus.UNAVAILABLE,
                bank_id=self.bank_id_for_org(query.organization_id),
                insight_text=None,
                warnings=["Hindsight Cloud reflect unavailable (test simulation)."],
            )
        return super().reflect(query)

    def retain_feedback(self, payload, *, document_id=None):
        if self.fail_retain:
            return RetainResult(
                status=MemoryOperationStatus.FAILED,
                bank_id=self.bank_id_for_org(payload.organization_id),
                document_id=None,
                warnings=["Hindsight retain failed (test simulation)."],
            )
        return super().retain_feedback(payload, document_id=document_id)


def _build_client(
    *,
    repo: InMemoryIncidentRepository,
    users: dict[str, AuthenticatedUser],
    groq: _ConfigurableGroq,
    memory: MockMemoryAdapter,
    ws_manager: IncidentWebSocketManager,
) -> TestClient:
    app = create_app()
    settings = Settings(
        _env_file=None,
        APP_ENV="development",
        CORS_ORIGINS="https://sentinel-ai-1-1.onrender.com,http://localhost:5173",
        STORAGE_BACKEND_MODE="memory",
        MEMORY_ADAPTER_MODE="mock",
    )
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_repository] = lambda: repo
    app.dependency_overrides[get_memory_adapter] = lambda: memory
    app.dependency_overrides[get_groq_analyzer] = lambda: groq
    app.dependency_overrides[get_auth_verifier] = lambda: _FakeAuthVerifier(users)
    app.dependency_overrides[get_ws_manager] = lambda: ws_manager
    return TestClient(app)


def test_full_three_workflow_lifecycle_auth_isolation_validation_and_ws_events() -> None:
    org_a = uuid4()
    org_b = uuid4()
    user_a = AuthenticatedUser(user_id=uuid4(), email="a@example.com")
    user_b = AuthenticatedUser(user_id=uuid4(), email="b@example.com")
    repo = InMemoryIncidentRepository()
    repo.add_membership(user_a.user_id, org_a, "owner")
    repo.add_membership(user_b.user_id, org_b, "owner")
    groq = _ConfigurableGroq()
    memory = MockMemoryAdapter()
    manager = IncidentWebSocketManager()
    client = _build_client(
        repo=repo,
        users={"tok-a": user_a, "tok-b": user_b},
        groq=groq,
        memory=memory,
        ws_manager=manager,
    )

    valid_payload = {
        "organization_id": str(org_a),
        "title": "Checkout HTTP 503 after deploy",
        "service_name": "payment-service",
        "environment": "production",
        "description": "Checkout requests timing out waiting for database connections.",
        "error_logs": "ERROR [payment-api] HikariPool-1 connection is not available",
        "reported_severity": "high",
        "metadata": {"region": "ap-south-1", "version": "v2.14.3"},
    }

    # Unauthenticated -> 401 across all three workflows
    assert client.post("/api/v1/incidents", json=valid_payload).status_code == 401
    assert client.post(f"/api/v1/incidents/{uuid4()}/analyze", json={"memory_enabled": True}).status_code == 401
    assert client.post(f"/api/v1/incidents/{uuid4()}/feedback", json={"outcome": "resolved"}).status_code == 401

    # Validation errors -> 422
    bad_payload = {**valid_payload, "title": "x", "description": "short"}
    assert client.post("/api/v1/incidents", headers={"Authorization": "Bearer tok-a"}, json=bad_payload).status_code == 422
    assert (
        client.post(
            "/api/v1/incidents",
            headers={"Authorization": "Bearer tok-a", "Idempotency-Key": "bad key!"},
            json=valid_payload,
        ).status_code
        == 422
    )

    # Cross-org creation -> 403
    assert (
        client.post(
            "/api/v1/incidents",
            headers={"Authorization": "Bearer tok-b"},
            json=valid_payload,
        ).status_code
        == 403
    )

    with client.websocket_connect(
        f"/api/v1/ws/incidents?organization_id={org_a}",
        headers={"Authorization": "Bearer tok-a"},
    ) as ws_a:
        ready = ws_a.receive_json()
        assert ready["type"] == "connection.ready"

        # 1. Submit Incident + idempotency replay + conflict
        idem_key = f"wf-inc-{uuid4().hex[:8]}"
        create_res = client.post(
            "/api/v1/incidents",
            headers={"Authorization": "Bearer tok-a", "Idempotency-Key": idem_key},
            json=valid_payload,
        )
        assert create_res.status_code == 201
        incident_id = create_res.json()["incident_id"]
        assert ws_a.receive_json()["type"] == "incident.created"

        replay_res = client.post(
            "/api/v1/incidents",
            headers={"Authorization": "Bearer tok-a", "Idempotency-Key": idem_key},
            json=valid_payload,
        )
        assert replay_res.status_code == 200
        assert replay_res.headers.get("x-idempotency-replayed") == "true"
        assert replay_res.json()["incident_id"] == incident_id

        conflict_res = client.post(
            "/api/v1/incidents",
            headers={"Authorization": "Bearer tok-a", "Idempotency-Key": idem_key},
            json={**valid_payload, "title": "Different title payload"},
        )
        assert conflict_res.status_code == 409

        # Cross-org read/analyze/feedback blocked
        assert client.get(f"/api/v1/incidents/{incident_id}", headers={"Authorization": "Bearer tok-b"}).status_code == 404
        assert (
            client.post(
                f"/api/v1/incidents/{incident_id}/analyze",
                headers={"Authorization": "Bearer tok-b"},
                json={"memory_enabled": True},
            ).status_code
            == 404
        )
        assert (
            client.post(
                f"/api/v1/incidents/{incident_id}/feedback",
                headers={"Authorization": "Bearer tok-b"},
                json={"outcome": "resolved"},
            ).status_code
            == 404
        )

        # Invalid max_recalled_memories -> 422
        assert (
            client.post(
                f"/api/v1/incidents/{incident_id}/analyze",
                headers={"Authorization": "Bearer tok-a"},
                json={"memory_enabled": True, "max_recalled_memories": 0},
            ).status_code
            == 422
        )

        # 2. Incident Analysis
        analyze_res = client.post(
            f"/api/v1/incidents/{incident_id}/analyze",
            headers={"Authorization": "Bearer tok-a"},
            json={"memory_enabled": True, "include_reflect": True, "max_recalled_memories": 5},
        )
        assert analyze_res.status_code == 200
        analysis = analyze_res.json()
        analysis_id = analysis["analysis_id"]
        assert analysis["analysis_status"] == "completed"
        assert analysis["severity"] == "critical"
        assert analysis["model_used"] == "openai/gpt-oss-120b"
        assert analysis["root_cause_hypotheses"][0]["is_verified"] is False
        assert {ws_a.receive_json()["type"], ws_a.receive_json()["type"]} == {
            "analysis.completed",
            "incident.updated",
        }

        # Create a second incident in org B to verify cross-incident analysis_id linkage blocked
        other_inc = client.post(
            "/api/v1/incidents",
            headers={"Authorization": "Bearer tok-b"},
            json={**valid_payload, "organization_id": str(org_b)},
        ).json()
        other_inc_id = other_inc["incident_id"]
        assert (
            client.post(
                f"/api/v1/incidents/{other_inc_id}/feedback",
                headers={"Authorization": "Bearer tok-b"},
                json={"analysis_id": analysis_id, "outcome": "resolved"},
            ).status_code
            == 404
        )

        # 3. Engineer Feedback + whitespace-equivalent duplicate prevention
        fb_res = client.post(
            f"/api/v1/incidents/{incident_id}/feedback",
            headers={"Authorization": "Bearer tok-a"},
            json={
                "analysis_id": analysis_id,
                "outcome": "resolved",
                "confirmed_root_cause": "Unclosed transaction exhausting HikariPool",
                "successful_fix": "Released transaction context properly",
                "failed_fixes": ["Restarted pods"],
                "recommendation_helpful": True,
                "engineer_notes": "Confirmed under load test",
                "retain_in_memory": True,
            },
        )
        assert fb_res.status_code == 201
        fb_data = fb_res.json()
        assert fb_data["memory_retained"] is True
        assert fb_data["memory_reference_id"] is not None
        assert ws_a.receive_json()["type"] == "incident.updated"

        # Retry with surrounding whitespace -> must deduplicate cleanly (no duplicate row, no 409!)
        fb_dup = client.post(
            f"/api/v1/incidents/{incident_id}/feedback",
            headers={"Authorization": "Bearer tok-a"},
            json={
                "analysis_id": analysis_id,
                "outcome": "resolved",
                "confirmed_root_cause": "  Unclosed transaction exhausting HikariPool  ",
                "successful_fix": "  Released transaction context properly ",
                "failed_fixes": ["  Restarted pods  "],
                "recommendation_helpful": True,
                "engineer_notes": " Confirmed under load test ",
                "retain_in_memory": True,
            },
        )
        assert fb_dup.status_code == 201
        assert fb_dup.json()["feedback_id"] == fb_data["feedback_id"]
        assert any("idempotently" in w.lower() for w in fb_dup.json()["warnings"])

        # Verify persisted incident detail & feedback history count == 1
        detail = client.get(
            f"/api/v1/incidents/{incident_id}",
            headers={"Authorization": "Bearer tok-a"},
        ).json()
        assert detail["status"] == "resolved"
        assert detail["classified_severity"] == "critical"
        assert len(detail["feedback_history"]) == 1
        assert detail["feedback_history"][0]["retained_in_memory"] is True

        # Verify audit memory references contain verified=True retain record
        mem_res = client.get(
            f"/api/v1/incidents/{incident_id}/memories",
            headers={"Authorization": "Bearer tok-a"},
        ).json()
        assert any(item["operation"] == "retain" and item["verified"] is True for item in mem_res["items"])

    assert asyncio.run(manager.connection_count()) == 0


def test_provider_failure_degraded_states_and_unverified_feedback_guardrails() -> None:
    org_id = uuid4()
    user = AuthenticatedUser(user_id=uuid4(), email="ops@example.com")
    repo = InMemoryIncidentRepository()
    repo.add_membership(user.user_id, org_id, "owner")
    groq = _ConfigurableGroq(fail=True)
    memory = _FailingMemoryAdapter(fail_recall=True, fail_retain=True)
    manager = IncidentWebSocketManager()
    client = _build_client(
        repo=repo,
        users={"tok": user},
        groq=groq,
        memory=memory,
        ws_manager=manager,
    )

    inc_res = client.post(
        "/api/v1/incidents",
        headers={"Authorization": "Bearer tok"},
        json={
            "organization_id": str(org_id),
            "title": "API gateway 502 spike",
            "service_name": "edge-gateway",
            "environment": "staging",
            "description": "Upstream requests returning HTTP 502 sporadically.",
            "error_logs": "ERROR 502 Bad Gateway upstream reset",
            "reported_severity": "medium",
        },
    )
    assert inc_res.status_code == 201
    incident_id = inc_res.json()["incident_id"]

    # 1. Groq failure -> honest failed analysis, zero fabricated hypotheses, incident stays open/medium
    failed_analysis = client.post(
        f"/api/v1/incidents/{incident_id}/analyze",
        headers={"Authorization": "Bearer tok"},
        json={"memory_enabled": True, "include_reflect": True},
    )
    assert failed_analysis.status_code == 200
    fa_data = failed_analysis.json()
    assert fa_data["analysis_status"] == "failed"
    assert fa_data["root_cause_hypotheses"] == []
    assert fa_data["recommended_actions"] == []
    assert fa_data["model_used"] is None
    inc_after_fail = client.get(f"/api/v1/incidents/{incident_id}", headers={"Authorization": "Bearer tok"}).json()
    assert inc_after_fail["status"] == "open"
    assert inc_after_fail["classified_severity"] is None

    # 2. Groq succeeds while Hindsight recall unavailable -> degraded_no_memory + warnings
    groq.fail = False
    degraded = client.post(
        f"/api/v1/incidents/{incident_id}/analyze",
        headers={"Authorization": "Bearer tok"},
        json={"memory_enabled": True, "include_reflect": True},
    )
    assert degraded.status_code == 200
    deg_data = degraded.json()
    assert deg_data["analysis_status"] == "degraded_no_memory"
    assert deg_data["root_cause_hypotheses"][0]["is_verified"] is False
    assert any("unavailable" in w.lower() for w in deg_data["warnings"])

    # 3. Unverified resolved feedback (no root cause/fix) + retain failure -> honest persistence, not resolved
    fb_res = client.post(
        f"/api/v1/incidents/{incident_id}/feedback",
        headers={"Authorization": "Bearer tok"},
        json={
            "outcome": "resolved",
            "failed_fixes": ["Flushed DNS cache"],
            "recommendation_helpful": False,
            "retain_in_memory": True,
        },
    )
    assert fb_res.status_code == 201
    fb_data = fb_res.json()
    assert fb_data["memory_retained"] is False
    assert fb_data["memory_reference_id"] is None
    assert any("failed" in w.lower() for w in fb_data["warnings"])
    inc_after_fb = client.get(f"/api/v1/incidents/{incident_id}", headers={"Authorization": "Bearer tok"}).json()
    # Must NOT mark incident resolved without confirmed root cause or successful fix
    assert inc_after_fb["status"] != "resolved"
    assert len(inc_after_fb["feedback_history"]) == 1
    assert inc_after_fb["feedback_history"][0]["retained_in_memory"] is False
