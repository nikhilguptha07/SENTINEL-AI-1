"""Shared pytest fixtures for offline SENTINEL AI backend tests."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from backend.app.api.deps import (
    get_groq_analyzer,
    get_memory_adapter,
    get_repository,
)
from backend.app.core.config import Settings
from backend.app.core.security import AuthenticatedUser, get_current_user
from backend.app.main import create_app
from backend.app.repositories.memory_repo import InMemoryIncidentRepository
from backend.app.services.groq_service import GroqIncidentAnalyzer
from backend.app.services.memory_adapter import MockMemoryAdapter


@dataclass
class _FakeMessage:
    content: str | None
    tool_calls: Any = None


@dataclass
class _FakeChoice:
    message: _FakeMessage


@dataclass
class _FakeCompletion:
    choices: list[_FakeChoice]


class FakeGroqSDKClient:
    """Offline stand-in for ``groq.Groq`` returning deterministic structured JSON."""

    def __init__(self, responses: list[Any] | None = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self._responses = list(responses) if responses is not None else []
        self.chat = self
        self.completions = self

    def create(self, **kwargs: Any) -> _FakeCompletion:
        self.calls.append(kwargs)
        if self._responses:
            next_item = self._responses.pop(0)
            if isinstance(next_item, Exception):
                raise next_item
            if isinstance(next_item, _FakeCompletion):
                return next_item
            return _FakeCompletion(choices=[_FakeChoice(message=_FakeMessage(content=json.dumps(next_item)))])

        user_msg = kwargs["messages"][-1]["content"]
        has_memory = "<untrusted_memory_evidence>" in user_msg
        payload = {
            "affected_services": ["payment-service"],
            "severity": "critical" if has_memory else "high",
            "summary": (
                "Checkout requests failing with HTTP 503 matching prior DB pool leak incident."
                if has_memory
                else "Checkout requests intermittently failing with HTTP 503 and DB pool timeouts."
            ),
            "uncertainty_explanation": (
                "Hypothesis correlates with recalled verified history; still requires live DB inspection."
                if has_memory
                else "No prior organizational memory available; root cause not yet confirmed."
            ),
            "root_cause_hypotheses": [
                {
                    "hypothesis": (
                        "Unclosed DB session in checkout retry path exhausting HikariPool."
                        if has_memory
                        else "Database connection pool exhaustion or downstream DB latency."
                    ),
                    "confidence": 0.88 if has_memory else 0.62,
                    "rationale": (
                        "Matches recalled verified incident and HikariPool timeout signature."
                        if has_memory
                        else "Error logs show HikariPool acquisition timeout after 30000ms."
                    ),
                }
            ],
            "recommended_actions": [
                {
                    "step": 1,
                    "action": "Inspect active PostgreSQL connections and HikariPool metrics.",
                    "risk_level": "safe_read_only",
                    "source": "hindsight_verified_history" if has_memory else "groq_reasoning",
                },
                {
                    "step": 2,
                    "action": (
                        "Audit checkout retry path for unclosed transactions before tuning pool size."
                        if has_memory
                        else "Restart payment-service pods if traffic queue remains saturated."
                    ),
                    "risk_level": "requires_engineer_approval",
                    "source": "hindsight_verified_history" if has_memory else "groq_reasoning",
                },
            ],
        }
        return _FakeCompletion(
            choices=[_FakeChoice(message=_FakeMessage(content=json.dumps(payload)))]
        )


@pytest.fixture
def org_id() -> UUID:
    return UUID("550e8400-e29b-41d4-a716-446655440000")


@pytest.fixture
def other_org_id() -> UUID:
    return UUID("660e8400-e29b-41d4-a716-446655440999")


@pytest.fixture
def user_id() -> UUID:
    return UUID("11111111-2222-3333-4444-555555555555")


@pytest.fixture
def test_settings() -> Settings:
    return Settings(
        APP_ENV="development",
        GROQ_API_KEY="dummy-groq-test-key",
        GROQ_MODEL="openai/gpt-oss-120b",
        GROQ_FALLBACK_MODEL="qwen/qwen3.8-27b",
        GROQ_TIMEOUT_SECONDS=15.0,
        GROQ_MAX_RETRIES=1,
        MEMORY_ADAPTER_MODE="mock",
        STORAGE_BACKEND_MODE="memory",
    )


@pytest.fixture
def memory_repo(user_id: UUID, org_id: UUID) -> InMemoryIncidentRepository:
    repo = InMemoryIncidentRepository()
    repo.add_membership(user_id, org_id)
    return repo


@pytest.fixture
def mock_memory_adapter() -> MockMemoryAdapter:
    return MockMemoryAdapter()


@pytest.fixture
def fake_groq_sdk() -> FakeGroqSDKClient:
    return FakeGroqSDKClient()


@pytest.fixture
def api_client(
    test_settings: Settings,
    memory_repo: InMemoryIncidentRepository,
    mock_memory_adapter: MockMemoryAdapter,
    fake_groq_sdk: FakeGroqSDKClient,
    user_id: UUID,
) -> TestClient:
    app = create_app()
    auth_user = AuthenticatedUser(user_id=user_id, email="venky@example.com")
    groq_analyzer = GroqIncidentAnalyzer(settings=test_settings, client=fake_groq_sdk)  # type: ignore[arg-type]

    app.dependency_overrides[get_current_user] = lambda: auth_user
    app.dependency_overrides[get_repository] = lambda: memory_repo
    app.dependency_overrides[get_memory_adapter] = lambda: mock_memory_adapter
    app.dependency_overrides[get_groq_analyzer] = lambda: groq_analyzer
    return TestClient(app)
