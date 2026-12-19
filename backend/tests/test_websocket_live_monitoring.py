"""Behavioral tests for authenticated, organization-scoped WebSocket live monitoring."""

from __future__ import annotations

import asyncio
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from backend.app.api.deps import get_groq_analyzer, get_memory_adapter, get_repository
from backend.app.core.config import Settings, get_settings
from backend.app.core.errors import AppError
from backend.app.core.security import AuthenticatedUser, get_auth_verifier
from backend.app.main import create_app
from backend.app.repositories.memory_repo import InMemoryIncidentRepository
from backend.app.schemas.common import ActionRiskLevel, ActionSource, Severity
from backend.app.services.groq_service import (
    GroqAnalysisResult,
    StructuredActionOutput,
    StructuredHypothesisOutput,
    StructuredIncidentAnalysis,
)
from backend.app.services.memory_adapter import MockMemoryAdapter
from backend.app.services.ws_manager import (
    WS_AUTH_PREFIX,
    WS_SUBPROTOCOL,
    IncidentWebSocketManager,
    get_ws_manager,
)


class _FakeAuthVerifier:
    def __init__(self, users: dict[str, AuthenticatedUser]) -> None:
        self._users = users

    def verify_token(self, token: str) -> AuthenticatedUser:
        user = self._users.get(token)
        if user is None:
            raise AppError(401, "INVALID_TOKEN", "Invalid or expired token.")
        return user


class _StaticGroqAnalyzer:
    def analyze_incident(self, **kwargs) -> GroqAnalysisResult:
        return GroqAnalysisResult(
            analysis=StructuredIncidentAnalysis(
                affected_services=[kwargs.get("service_name") or "payment-service"],
                severity=Severity.CRITICAL,
                summary="Synthetic Groq triage summary.",
                uncertainty_explanation="Unverified hypothesis pending engineer confirmation.",
                root_cause_hypotheses=[
                    StructuredHypothesisOutput(
                        hypothesis="Possible DB pool saturation.",
                        confidence=0.72,
                        rationale="Matches timeout error signature.",
                    )
                ],
                recommended_actions=[
                    StructuredActionOutput(
                        step=1,
                        action="Inspect DB pool wait metrics.",
                        risk_level=ActionRiskLevel.SAFE_READ_ONLY,
                        source=ActionSource.GROQ_REASONING,
                    )
                ],
            ),
            model_used="openai/gpt-oss-120b",
            warnings=[],
        )


def _make_ws_app(
    *,
    users: dict[str, AuthenticatedUser],
    repo: InMemoryIncidentRepository,
    manager: IncidentWebSocketManager,
    settings: Settings | None = None,
) -> TestClient:
    app = create_app()
    memory = MockMemoryAdapter()
    groq = _StaticGroqAnalyzer()
    active_settings = settings or Settings(
        _env_file=None,
        APP_ENV="development",
        CORS_ORIGINS="https://sentinel-ai-1-1.onrender.com,http://localhost:5173",
        STORAGE_BACKEND_MODE="memory",
        MEMORY_ADAPTER_MODE="mock",
    )
    app.dependency_overrides[get_settings] = lambda: active_settings
    app.dependency_overrides[get_repository] = lambda: repo
    app.dependency_overrides[get_memory_adapter] = lambda: memory
    app.dependency_overrides[get_groq_analyzer] = lambda: groq
    app.dependency_overrides[get_auth_verifier] = lambda: _FakeAuthVerifier(users)
    app.dependency_overrides[get_ws_manager] = lambda: manager
    return TestClient(app)


def test_ws_rejects_unauthorized_query_token_bad_origin_missing_org_and_cross_tenant() -> None:
    org_a = uuid4()
    org_b = uuid4()
    user_a = AuthenticatedUser(user_id=uuid4(), email="a@example.com")
    user_orphan = AuthenticatedUser(user_id=uuid4(), email="orphan@example.com")
    repo = InMemoryIncidentRepository()
    repo.add_membership(user_a.user_id, org_a, "owner")
    manager = IncidentWebSocketManager()
    client = _make_ws_app(
        users={"tok-a": user_a, "tok-orphan": user_orphan},
        repo=repo,
        manager=manager,
    )

    # 1. Missing token
    with pytest.raises(WebSocketDisconnect) as exc1:
        with client.websocket_connect(f"/api/v1/ws/incidents?organization_id={org_a}"):
            pass
    assert exc1.value.code == 1008

    # 2. Query-string JWT forbidden
    with pytest.raises(WebSocketDisconnect) as exc2:
        with client.websocket_connect(
            f"/api/v1/ws/incidents?organization_id={org_a}&token=tok-a"
        ):
            pass
    assert exc2.value.code == 1008

    # 3. Invalid JWT
    with pytest.raises(WebSocketDisconnect) as exc3:
        with client.websocket_connect(
            f"/api/v1/ws/incidents?organization_id={org_a}",
            headers={"Authorization": "Bearer invalid-jwt"},
        ):
            pass
    assert exc3.value.code == 1008

    # 4. Disallowed Origin (CSWSH protection)
    with pytest.raises(WebSocketDisconnect) as exc4:
        with client.websocket_connect(
            f"/api/v1/ws/incidents?organization_id={org_a}",
            headers={
                "Authorization": "Bearer tok-a",
                "Origin": "https://evil.example.com",
            },
        ):
            pass
    assert exc4.value.code == 1008

    # 5. Authenticated user with zero org memberships
    with pytest.raises(WebSocketDisconnect) as exc5:
        with client.websocket_connect(
            "/api/v1/ws/incidents",
            headers={"Authorization": "Bearer tok-orphan"},
        ):
            pass
    assert exc5.value.code == 1008

    # 6. Cross-tenant organization_id rejected
    with pytest.raises(WebSocketDisconnect) as exc6:
        with client.websocket_connect(
            f"/api/v1/ws/incidents?organization_id={org_b}",
            headers={"Authorization": "Bearer tok-a"},
        ):
            pass
    assert exc6.value.code == 1008

    assert asyncio.run(manager.connection_count()) == 0


def test_ws_subprotocol_handshake_heartbeat_events_isolation_redaction_and_cleanup() -> None:
    org_a = uuid4()
    org_b = uuid4()
    user_a = AuthenticatedUser(user_id=uuid4(), email="alice.private@example.com")
    user_b = AuthenticatedUser(user_id=uuid4(), email="bob.private@example.com")
    repo = InMemoryIncidentRepository()
    repo.add_membership(user_a.user_id, org_a, "owner")
    repo.add_membership(user_b.user_id, org_b, "owner")
    manager = IncidentWebSocketManager()
    client = _make_ws_app(
        users={"tok-a": user_a, "tok-b": user_b},
        repo=repo,
        manager=manager,
    )

    synthetic_secret = "gsk_" + "wssecretvalue1234567890"
    with (
        client.websocket_connect(
            f"/api/v1/ws/incidents?organization_id={org_a}",
            subprotocols=[WS_SUBPROTOCOL, f"{WS_AUTH_PREFIX}tok-a"],
            headers={"Origin": "https://sentinel-ai-1-1.onrender.com"},
        ) as ws_a,
        client.websocket_connect(
            f"/api/v1/ws/incidents?organization_id={org_b}",
            headers={
                "Authorization": "Bearer tok-b",
                "Origin": "https://sentinel-ai-1-1.onrender.com",
            },
        ) as ws_b,
    ):
        # Negotiated subprotocol must be sentinel.v1 ONLY (never echo JWT subprotocol)
        assert ws_a.accepted_subprotocol == WS_SUBPROTOCOL

        ready_a = ws_a.receive_json()
        assert ready_a["type"] == "connection.ready"
        assert ready_a["organization_id"] == str(org_a)
        assert ready_a["hindsight_bank_id"] == f"sentinel-org-{org_a}"

        ready_b = ws_b.receive_json()
        assert ready_b["type"] == "connection.ready"
        assert ready_b["organization_id"] == str(org_b)

        # Client ping -> server pong heartbeat
        ws_a.send_json({"type": "ping"})
        pong_a = ws_a.receive_json()
        assert pong_a["type"] == "pong"

        # 1. Create incident in Org A (containing synthetic secret + PII email in logs/description)
        idem_key = f"ws-inc-{uuid4().hex[:8]}"
        create_payload = {
            "organization_id": str(org_a),
            "title": f"Checkout 503 alert for contact alice@corp.io token={synthetic_secret}",
            "service_name": "payment-service",
            "environment": "production",
            "description": "Users seeing 503 errors from 203.0.113.55",
            "error_logs": f"ERROR HikariPool-1 secret={synthetic_secret} email=alice@corp.io",
            "reported_severity": "high",
        }
        create_resp = client.post(
            "/api/v1/incidents",
            headers={"Authorization": "Bearer tok-a", "Idempotency-Key": idem_key},
            json=create_payload,
        )
        assert create_resp.status_code == 201
        incident_id = create_resp.json()["incident_id"]

        evt_created = ws_a.receive_json()
        assert evt_created["type"] == "incident.created"
        assert evt_created["organization_id"] == str(org_a)
        assert evt_created["incident_id"] == incident_id
        # Verify zero secrets, PII, description, or error_logs leaked over WS
        serialized = str(evt_created)
        assert synthetic_secret not in serialized
        assert "alice@corp.io" not in serialized
        assert "203.0.113.55" not in serialized
        assert "error_logs" not in evt_created["payload"]
        assert "description" not in evt_created["payload"]

        # Replaying same Idempotency-Key must NOT emit a duplicate incident.created
        replay_resp = client.post(
            "/api/v1/incidents",
            headers={"Authorization": "Bearer tok-a", "Idempotency-Key": idem_key},
            json=create_payload,
        )
        assert replay_resp.status_code == 200
        assert replay_resp.headers.get("x-idempotency-replayed") == "true"

        # 2. Analyze incident in Org A -> emits analysis.completed + incident.updated
        analyze_resp = client.post(
            f"/api/v1/incidents/{incident_id}/analyze",
            headers={"Authorization": "Bearer tok-a"},
            json={"memory_enabled": True, "include_reflect": True, "max_recalled_memories": 5},
        )
        assert analyze_resp.status_code == 200

        evt_1 = ws_a.receive_json()
        evt_2 = ws_a.receive_json()
        received_types = {evt_1["type"], evt_2["type"]}
        assert received_types == {"analysis.completed", "incident.updated"}
        assert evt_1["organization_id"] == str(org_a)
        assert evt_2["organization_id"] == str(org_a)

        # 3. Verified feedback resolving incident -> emits incident.updated
        fb_resp = client.post(
            f"/api/v1/incidents/{incident_id}/feedback",
            headers={"Authorization": "Bearer tok-a"},
            json={
                "outcome": "resolved",
                "confirmed_root_cause": "Pool limit too low",
                "successful_fix": "Raised HikariPool max_size",
                "failed_fixes": [],
                "recommendation_helpful": True,
                "retain_in_memory": False,
            },
        )
        assert fb_resp.status_code == 201
        evt_resolved = ws_a.receive_json()
        assert evt_resolved["type"] == "incident.updated"
        assert evt_resolved["payload"]["status"] == "resolved"

        # 4. General chat message -> emits NO events; Org B incident -> received ONLY by ws_b
        chat_resp = client.post(
            "/api/v1/messages/process",
            headers={"Authorization": "Bearer tok-a"},
            json={"message": "hello!"},
        )
        assert chat_resp.status_code == 200

        org_b_resp = client.post(
            "/api/v1/messages/process",
            headers={"Authorization": "Bearer tok-b"},
            json={"message": "billing-api returning HTTP 503 outage"},
        )
        assert org_b_resp.status_code == 200
        org_b_inc_id = org_b_resp.json()["incident_id"]

        b_evt_1 = ws_b.receive_json()
        b_evt_2 = ws_b.receive_json()
        # First events Org B receives MUST be its own incident — zero Org A cross-tenant leakage!
        assert {b_evt_1["type"], b_evt_2["type"]} == {"incident.created", "analysis.completed"}
        assert b_evt_1["organization_id"] == str(org_b)
        assert b_evt_1["incident_id"] == org_b_inc_id
        assert b_evt_2["organization_id"] == str(org_b)
        assert b_evt_2["incident_id"] == org_b_inc_id

    # After both clients disconnect, manager must cleanly prune all sockets
    assert asyncio.run(manager.connection_count()) == 0
    assert asyncio.run(manager.connection_count(UUID(str(org_a)))) == 0
    assert asyncio.run(manager.connection_count(UUID(str(org_b)))) == 0
