"""Schemas for automatic user message classification and intake processing."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal
from uuid import UUID

from pydantic import Field, field_validator

from backend.app.schemas.analysis import AnalysisResponse
from backend.app.schemas.common import ContractModel, Environment
from backend.app.schemas.incidents import IncidentResponse


class MessageIntent(str, Enum):
    """Supported message intents for the automatic intake pipeline."""

    SECURITY_INCIDENT = "security_incident"
    OPERATIONAL_INCIDENT = "operational_incident"
    SUSPICIOUS_ACTIVITY = "suspicious_activity"
    SYSTEM_FAILURE = "system_failure"
    THREAT_REPORT = "threat_report"
    GENERAL_CONVERSATION = "general_conversation"
    FOLLOW_UP_MESSAGE = "follow_up_message"
    INCIDENT_UPDATE = "incident_update"


INCIDENT_CREATING_INTENTS: frozenset[MessageIntent] = frozenset(
    {
        MessageIntent.SECURITY_INCIDENT,
        MessageIntent.OPERATIONAL_INCIDENT,
        MessageIntent.SUSPICIOUS_ACTIVITY,
        MessageIntent.SYSTEM_FAILURE,
        MessageIntent.THREAT_REPORT,
    }
)


class ConversationTurn(ContractModel):
    """Bounded prior conversation turn for context-aware classification."""

    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=2000)


class MessageProcessRequest(ContractModel):
    """Request payload for ``POST /api/v1/messages/process``."""

    message: str = Field(min_length=1, max_length=12000)
    organization_id: UUID | None = None
    incident_id: UUID | None = None
    service_name: str | None = Field(default=None, max_length=100)
    environment: Environment = Environment.PRODUCTION
    error_logs: str | None = Field(default=None, max_length=20000)
    memory_enabled: bool = True
    include_reflect: bool = True
    conversation_history: list[ConversationTurn] = Field(default_factory=list, max_length=10)

    @field_validator("message")
    @classmethod
    def validate_message(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("message must not be blank")
        return stripped

    @field_validator("service_name")
    @classmethod
    def validate_service_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None


class ProcessingStep(ContractModel):
    """Traceable status for one stage of the automatic message processing pipeline."""

    step: str
    status: Literal["completed", "skipped", "degraded", "failed"]
    detail: str


class ProviderStatusSnapshot(ContractModel):
    """Non-secret configuration readiness flags returned alongside intake results."""

    groq_configured: bool
    hindsight_configured: bool
    supabase_configured: bool


class MessageProcessResponse(ContractModel):
    """Response payload for ``POST /api/v1/messages/process``."""

    message_id: UUID
    intent: MessageIntent
    confidence: float = Field(ge=0.0, le=1.0)
    classification_method: str = "deterministic_rules"
    matched_signals: list[str] = Field(default_factory=list)
    organization_id: UUID
    hindsight_bank_id: str
    processing_steps: list[ProcessingStep] = Field(default_factory=list)
    reply: str
    incident_created: bool = False
    incident_id: UUID | None = None
    incident: IncidentResponse | None = None
    analysis: AnalysisResponse | None = None
    replayed: bool = False
    groq_called: bool = False
    hindsight_recalled: bool = False
    memory_retained: bool = False
    warnings: list[str] = Field(default_factory=list)
    provider_status: ProviderStatusSnapshot
    created_at: datetime
