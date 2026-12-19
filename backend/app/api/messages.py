"""Automatic user message intake and intent-routed AI triage endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Header, Response

from backend.app.api.deps import get_incident_agent, get_repository, require_org_membership
from backend.app.api.incidents import _validate_idempotency_key
from backend.app.core.config import Settings, get_settings
from backend.app.core.errors import AppError
from backend.app.core.security import AuthenticatedUser, get_current_user
from backend.app.repositories.base import IncidentRepository
from backend.app.schemas.messages import MessageProcessRequest, MessageProcessResponse
from backend.app.services.incident_agent import IncidentAgentService
from backend.app.services.message_intake import MessageIntakeService
from backend.app.services.ws_manager import (
    IncidentWebSocketManager,
    build_analysis_event_payload,
    build_incident_event_payload,
    get_ws_manager,
)

router = APIRouter(prefix="/messages", tags=["messages"])


@router.post("/process", response_model=MessageProcessResponse)
def process_message(
    payload: MessageProcessRequest,
    response: Response,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
    agent: IncidentAgentService = Depends(get_incident_agent),
    settings: Settings = Depends(get_settings),
    ws_manager: IncidentWebSocketManager = Depends(get_ws_manager),
) -> MessageProcessResponse:
    """Authenticate, resolve organization, classify, recall memory, analyze, and persist automatically."""
    if payload.organization_id is not None:
        role = require_org_membership(repository, user, payload.organization_id)
        org_id = payload.organization_id
    else:
        memberships = repository.get_user_organizations(user.user_id)
        if not memberships:
            raise AppError(
                status_code=403,
                code="MISSING_ORGANIZATION_MEMBERSHIP",
                message=(
                    "Your account does not belong to any organization yet. "
                    "Ask an administrator to add your user to organization_members."
                ),
            )
        org_id = memberships[0]["organization_id"]
        role = str(memberships[0]["role"])

    validated_key = _validate_idempotency_key(idempotency_key)
    intake = MessageIntakeService(
        repository=repository,
        agent=agent,
        settings=settings,
    )
    result = intake.process_message(
        user_id=user.user_id,
        organization_id=org_id,
        role=role,
        payload=payload,
        idempotency_key=validated_key,
    )
    if result.replayed:
        response.headers["X-Idempotency-Replayed"] = "true"
    else:
        if result.incident_created and result.incident is not None:
            ws_manager.publish_incident_event(
                "incident.created",
                organization_id=result.organization_id,
                incident_id=result.incident.incident_id,
                payload=build_incident_event_payload(result.incident),
            )
        elif result.groq_called and result.incident is not None:
            ws_manager.publish_incident_event(
                "incident.updated",
                organization_id=result.organization_id,
                incident_id=result.incident.incident_id,
                payload=build_incident_event_payload(result.incident),
            )
        if result.groq_called and result.analysis is not None and result.incident is not None:
            ws_manager.publish_incident_event(
                "analysis.completed",
                organization_id=result.organization_id,
                incident_id=result.incident.incident_id,
                payload=build_analysis_event_payload(
                    result.analysis,
                    incident_status=str(getattr(result.incident.status, "value", result.incident.status)),
                ),
            )
    return result
