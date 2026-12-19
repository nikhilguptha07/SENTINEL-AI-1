"""Incident lifecycle, AI analysis, feedback, and memory evidence routes."""

from __future__ import annotations

import hashlib
import json
import re
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Response, status

from backend.app.api.deps import (
    get_incident_agent,
    get_repository,
    require_org_membership,
)
from backend.app.core.errors import AppError
from backend.app.core.logging import log_audit_event
from backend.app.core.sanitization import redact_for_external, sanitize_incident_for_role
from backend.app.core.security import AuthenticatedUser, get_current_user
from backend.app.repositories.base import IncidentRepository
from backend.app.schemas.analysis import AnalysisResponse, AnalyzeIncidentRequest
from backend.app.schemas.common import IncidentStatus, Severity
from backend.app.schemas.feedback import FeedbackCreateRequest, FeedbackResponse
from backend.app.schemas.incidents import (
    IncidentCreateRequest,
    IncidentDetailResponse,
    IncidentListResponse,
    IncidentResponse,
)
from backend.app.schemas.memories import IncidentMemoriesResponse
from backend.app.services.incident_agent import IncidentAgentService
from backend.app.services.ws_manager import (
    IncidentWebSocketManager,
    build_analysis_event_payload,
    build_incident_event_payload,
    get_ws_manager,
)

router = APIRouter(prefix="/incidents", tags=["incidents"])

_IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def _validate_idempotency_key(raw_key: str | None) -> str | None:
    if raw_key is None:
        return None
    cleaned = raw_key.strip()
    if not cleaned:
        raise AppError(
            status_code=422,
            code="VALIDATION_ERROR",
            message="Idempotency-Key header must not be blank.",
        )
    if not _IDEMPOTENCY_KEY_RE.fullmatch(cleaned):
        raise AppError(
            status_code=422,
            code="VALIDATION_ERROR",
            message=(
                "Idempotency-Key must be 1-128 characters using letters, digits, "
                "'.', '_', ':', or '-'."
            ),
        )
    return cleaned


def _incident_request_fingerprint(payload: IncidentCreateRequest) -> str:
    canonical = json.dumps(
        payload.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _get_authorized_incident(
    incident_id: UUID,
    user: AuthenticatedUser,
    repository: IncidentRepository,
) -> IncidentResponse:
    incident = repository.get_incident(incident_id, user_id=user.user_id)
    if incident is None:
        raise AppError(
            status_code=404,
            code="NOT_FOUND",
            message="Incident not found.",
        )
    require_org_membership(repository, user, incident.organization_id)
    return incident


@router.post(
    "",
    response_model=IncidentResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_incident(
    payload: IncidentCreateRequest,
    response: Response,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
    ws_manager: IncidentWebSocketManager = Depends(get_ws_manager),
) -> IncidentResponse:
    """Create and persist a new engineering incident (supports optional ``Idempotency-Key``)."""
    role = require_org_membership(repository, user, payload.organization_id)
    validated_key = _validate_idempotency_key(idempotency_key)
    if validated_key is not None:
        fingerprint = _incident_request_fingerprint(payload)
        created, replayed = repository.create_incident_idempotent(
            user.user_id,
            payload,
            idempotency_key=validated_key,
            request_fingerprint=fingerprint,
        )
        if replayed:
            response.status_code = status.HTTP_200_OK
            response.headers["X-Idempotency-Replayed"] = "true"
        log_audit_event(
            "incident.created" if not replayed else "incident.create_replayed",
            incident_id=created.incident_id,
            organization_id=created.organization_id,
            service_name=created.service_name,
            environment=created.environment,
        )
        if not replayed:
            ws_manager.publish_incident_event(
                "incident.created",
                organization_id=created.organization_id,
                incident_id=created.incident_id,
                payload=build_incident_event_payload(created),
            )
        return sanitize_incident_for_role(created, role)

    created = repository.create_incident(user.user_id, payload)
    log_audit_event(
        "incident.created",
        incident_id=created.incident_id,
        organization_id=created.organization_id,
        service_name=created.service_name,
        environment=created.environment,
    )
    ws_manager.publish_incident_event(
        "incident.created",
        organization_id=created.organization_id,
        incident_id=created.incident_id,
        payload=build_incident_event_payload(created),
    )
    return sanitize_incident_for_role(created, role)


@router.get("", response_model=IncidentListResponse)
def list_incidents(
    organization_id: UUID | None = Query(default=None),
    service_name: str | None = Query(default=None, min_length=1, max_length=100),
    incident_status: IncidentStatus | None = Query(default=None, alias="status"),
    severity: Severity | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
) -> IncidentListResponse:
    """List incidents scoped to the caller's authorized organization(s)."""
    prechecked_role: str | None = None
    if organization_id is not None:
        prechecked_role = require_org_membership(repository, user, organization_id)
        org_ids = [organization_id]
    else:
        org_ids = repository.get_user_organization_ids(user.user_id)

    items, total = repository.list_incidents(
        organization_ids=org_ids,
        service_name=service_name,
        status=str(incident_status.value) if incident_status else None,
        severity=str(severity.value) if severity else None,
        limit=limit,
        offset=offset,
        user_id=user.user_id,
    )
    unique_org_ids = list(dict.fromkeys(org_ids))
    if prechecked_role is not None:
        all_privileged = prechecked_role in ("owner", "admin")
    else:
        all_privileged = bool(unique_org_ids)
        for oid in unique_org_ids:
            role = repository.get_org_member_role(user.user_id, oid)
            if role not in ("owner", "admin"):
                all_privileged = False
                break
    if unique_org_ids and not all_privileged:
        items = [
            item.model_copy(
                update={
                    "title": redact_for_external(item.title),
                    "service_name": redact_for_external(item.service_name),
                }
            )
            for item in items
        ]
    return IncidentListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/{incident_id}", response_model=IncidentDetailResponse)
def get_incident_details(
    incident_id: UUID,
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
) -> IncidentDetailResponse:
    """Return full incident details, latest AI analysis, and feedback history."""
    incident = _get_authorized_incident(incident_id, user, repository)
    role = repository.get_org_member_role(user.user_id, incident.organization_id)
    safe_incident = sanitize_incident_for_role(incident, role)
    latest_analysis = repository.get_latest_analysis(
        incident_id,
        organization_id=incident.organization_id,
        user_id=user.user_id,
    )
    feedback_history = repository.list_feedback_for_incident(
        incident_id,
        organization_id=incident.organization_id,
        user_id=user.user_id,
    )
    return IncidentDetailResponse(
        **safe_incident.model_dump(),
        latest_analysis=latest_analysis,
        feedback_history=feedback_history,
    )


@router.post("/{incident_id}/analyze", response_model=AnalysisResponse)
def analyze_incident(
    incident_id: UUID,
    payload: AnalyzeIncidentRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
    agent: IncidentAgentService = Depends(get_incident_agent),
    ws_manager: IncidentWebSocketManager = Depends(get_ws_manager),
) -> AnalysisResponse:
    """Analyze an incident using Groq and (when enabled) Hindsight memory."""
    incident = _get_authorized_incident(incident_id, user, repository)
    analysis = agent.analyze_incident(incident, payload, user_id=user.user_id, persist=True)
    refreshed = repository.get_incident(
        incident.incident_id,
        user_id=user.user_id,
        organization_id=incident.organization_id,
    )
    effective_status = (
        str(getattr(refreshed.status, "value", refreshed.status))
        if refreshed is not None
        else str(getattr(incident.status, "value", incident.status))
    )
    ws_manager.publish_incident_event(
        "analysis.completed",
        organization_id=incident.organization_id,
        incident_id=incident.incident_id,
        payload=build_analysis_event_payload(analysis, incident_status=effective_status),
    )
    if refreshed is not None and (
        refreshed.status != incident.status
        or refreshed.classified_severity != incident.classified_severity
    ):
        ws_manager.publish_incident_event(
            "incident.updated",
            organization_id=refreshed.organization_id,
            incident_id=refreshed.incident_id,
            payload=build_incident_event_payload(refreshed),
        )
    return analysis


@router.post(
    "/{incident_id}/feedback",
    response_model=FeedbackResponse,
    status_code=status.HTTP_201_CREATED,
)
def submit_incident_feedback(
    incident_id: UUID,
    payload: FeedbackCreateRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
    agent: IncidentAgentService = Depends(get_incident_agent),
    ws_manager: IncidentWebSocketManager = Depends(get_ws_manager),
) -> FeedbackResponse:
    """Submit engineer verification feedback and retain verified learning in Hindsight."""
    incident = _get_authorized_incident(incident_id, user, repository)
    if payload.analysis_id is not None:
        linked = repository.get_analysis(
            payload.analysis_id,
            organization_id=incident.organization_id,
            user_id=user.user_id,
        )
        if linked is None or linked.incident_id != incident.incident_id:
            raise AppError(
                status_code=404,
                code="NOT_FOUND",
                message="Referenced analysis was not found for this incident.",
            )
    feedback = agent.process_feedback(incident, user.user_id, payload)
    refreshed = repository.get_incident(
        incident.incident_id,
        user_id=user.user_id,
        organization_id=incident.organization_id,
    )
    if refreshed is not None and refreshed.status != incident.status:
        ws_manager.publish_incident_event(
            "incident.updated",
            organization_id=refreshed.organization_id,
            incident_id=refreshed.incident_id,
            payload=build_incident_event_payload(refreshed),
        )
    return feedback


@router.get("/{incident_id}/memories", response_model=IncidentMemoriesResponse)
def get_incident_memories(
    incident_id: UUID,
    refresh: bool = Query(default=False),
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
    agent: IncidentAgentService = Depends(get_incident_agent),
) -> IncidentMemoriesResponse:
    """Return stored memory references and optional live Hindsight recall/reflect trace."""
    incident = _get_authorized_incident(incident_id, user, repository)
    return agent.get_incident_memories(incident, user_id=user.user_id, refresh=refresh)
