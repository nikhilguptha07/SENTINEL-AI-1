"""Automatic user message intake orchestration with idempotency and tenant isolation."""

from __future__ import annotations

import hashlib
import json
import time
from collections import OrderedDict
from threading import Lock
from typing import Any
from uuid import UUID, uuid4

from backend.app.core.config import Settings
from backend.app.core.errors import AppError
from backend.app.core.logging import log_audit_event
from backend.app.core.sanitization import (
    redact_for_external,
    redact_secrets,
    sanitize_incident_for_role,
)
from backend.app.repositories.base import IncidentRepository
from backend.app.schemas.analysis import AnalysisResponse, AnalyzeIncidentRequest
from backend.app.schemas.common import AnalysisStatus, utc_now
from backend.app.schemas.incidents import IncidentCreateRequest, IncidentResponse
from backend.app.schemas.messages import (
    INCIDENT_CREATING_INTENTS,
    MessageIntent,
    MessageProcessRequest,
    MessageProcessResponse,
    ProcessingStep,
    ProviderStatusSnapshot,
)
from backend.app.services.incident_agent import IncidentAgentService
from backend.app.services.message_classifier import (
    build_incident_title,
    classify_message,
    infer_service_name,
    infer_severity,
)
from memory import MemoryOperationStatus, RecallQuery

_CACHE_TTL_SECONDS = 900.0
_CACHE_MAX_ENTRIES = 500


class _MessageIdempotencyStore:
    """Process-local TTL cache + per-key locks to prevent duplicate Groq/intake execution."""

    def __init__(self) -> None:
        self._guard = Lock()
        self._entries: OrderedDict[tuple[str, str], tuple[str, MessageProcessResponse, float]] = OrderedDict()
        self._key_locks: dict[tuple[str, str], Lock] = {}

    def acquire_key_lock(self, cache_key: tuple[str, str]) -> Lock:
        with self._guard:
            lock = self._key_locks.get(cache_key)
            if lock is None:
                lock = Lock()
                self._key_locks[cache_key] = lock
            return lock

    def get(
        self,
        cache_key: tuple[str, str],
        fingerprint: str,
    ) -> MessageProcessResponse | None:
        now = time.monotonic()
        with self._guard:
            self._prune_expired(now)
            item = self._entries.get(cache_key)
            if item is None:
                return None
            saved_fp, response, expires_at = item
            if expires_at <= now:
                self._entries.pop(cache_key, None)
                return None
            if saved_fp != fingerprint:
                raise AppError(
                    status_code=409,
                    code="IDEMPOTENCY_CONFLICT",
                    message=(
                        "Idempotency-Key was already used with a different message payload "
                        "in this organization."
                    ),
                )
            self._entries.move_to_end(cache_key)
            return response.model_copy(update={"replayed": True})

    def put(
        self,
        cache_key: tuple[str, str],
        fingerprint: str,
        response: MessageProcessResponse,
    ) -> None:
        now = time.monotonic()
        with self._guard:
            self._prune_expired(now)
            self._entries[cache_key] = (fingerprint, response, now + _CACHE_TTL_SECONDS)
            self._entries.move_to_end(cache_key)
            while len(self._entries) > _CACHE_MAX_ENTRIES:
                evicted_key, _ = self._entries.popitem(last=False)
                evicted_lock = self._key_locks.get(evicted_key)
                if evicted_lock is not None and not evicted_lock.locked():
                    self._key_locks.pop(evicted_key, None)

    def _prune_expired(self, now: float) -> None:
        expired = [k for k, (_, _, exp) in self._entries.items() if exp <= now]
        for k in expired:
            self._entries.pop(k, None)
            lock = self._key_locks.get(k)
            if lock is not None and not lock.locked():
                self._key_locks.pop(k, None)


_SHARED_IDEMPOTENCY_STORE = _MessageIdempotencyStore()


def _request_fingerprint(
    organization_id: UUID,
    payload: MessageProcessRequest,
) -> str:
    canonical = json.dumps(
        {
            "organization_id": str(organization_id),
            **payload.model_dump(mode="json"),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _enum_val(value: Any) -> Any:
    return getattr(value, "value", value)


def _format_intent_name(intent: MessageIntent) -> str:
    return intent.value.replace("_", " ").title()


class MessageIntakeService:
    """Automatically classifies and routes every user message through the right pipeline."""

    def __init__(
        self,
        *,
        repository: IncidentRepository,
        agent: IncidentAgentService,
        settings: Settings,
        idempotency_store: _MessageIdempotencyStore | None = None,
    ) -> None:
        self._repo = repository
        self._agent = agent
        self._settings = settings
        self._store = idempotency_store or _SHARED_IDEMPOTENCY_STORE

    def _provider_status(self) -> ProviderStatusSnapshot:
        return ProviderStatusSnapshot(
            groq_configured=self._settings.groq_configured,
            hindsight_configured=self._settings.hindsight_configured,
            supabase_configured=self._settings.supabase_configured,
        )

    def _get_authorized_context_incident(
        self,
        incident_id: UUID,
        organization_id: UUID,
        user_id: UUID,
    ) -> IncidentResponse:
        incident = self._repo.get_incident(
            incident_id,
            user_id=user_id,
            organization_id=organization_id,
        )
        if incident is None or incident.organization_id != organization_id:
            raise AppError(
                status_code=404,
                code="NOT_FOUND",
                message="Referenced incident was not found in this organization.",
            )
        return incident

    def process_message(
        self,
        *,
        user_id: UUID,
        organization_id: UUID,
        role: str,
        payload: MessageProcessRequest,
        idempotency_key: str | None = None,
    ) -> MessageProcessResponse:
        """Process one user message with tenant isolation, idempotency, and safe AI routing."""
        fingerprint = _request_fingerprint(organization_id, payload)
        cache_key = (str(organization_id), idempotency_key) if idempotency_key else None

        if cache_key is not None:
            cached = self._store.get(cache_key, fingerprint)
            if cached is not None:
                return cached
            key_lock = self._store.acquire_key_lock(cache_key)
            with key_lock:
                cached = self._store.get(cache_key, fingerprint)
                if cached is not None:
                    return cached
                result = self._execute_pipeline(
                    user_id=user_id,
                    organization_id=organization_id,
                    role=role,
                    payload=payload,
                    idempotency_key=idempotency_key,
                    fingerprint=fingerprint,
                )
                self._store.put(cache_key, fingerprint, result)
                return result

        return self._execute_pipeline(
            user_id=user_id,
            organization_id=organization_id,
            role=role,
            payload=payload,
            idempotency_key=None,
            fingerprint=fingerprint,
        )

    def _execute_pipeline(
        self,
        *,
        user_id: UUID,
        organization_id: UUID,
        role: str,
        payload: MessageProcessRequest,
        idempotency_key: str | None,
        fingerprint: str,
    ) -> MessageProcessResponse:
        bank_id = self._agent._memory.bank_id_for_org(str(organization_id))
        now = utc_now()
        message_id = uuid4()
        warnings: list[str] = []
        steps: list[ProcessingStep] = [
            ProcessingStep(
                step="authenticate_and_scope",
                status="completed",
                detail=f"Verified organization membership and scoped memory bank '{bank_id}'.",
            )
        ]

        sanitized_message = redact_secrets(payload.message)
        display_message = redact_for_external(sanitized_message)
        sanitized_logs = redact_secrets(payload.error_logs) if payload.error_logs else None
        steps.append(
            ProcessingStep(
                step="sanitize",
                status="completed",
                detail="Redacted secrets and PII before classification and downstream processing.",
            )
        )

        # Verify incident context belongs to this caller's org before classifying/routing.
        context_incident: IncidentResponse | None = None
        if payload.incident_id is not None:
            context_incident = self._get_authorized_context_incident(
                payload.incident_id,
                organization_id,
                user_id,
            )

        classification = classify_message(
            sanitized_message,
            error_logs=sanitized_logs,
            incident_id_attached=context_incident is not None,
            conversation_history=payload.conversation_history,
        )
        intent = classification.intent
        steps.append(
            ProcessingStep(
                step="classify_intent",
                status="completed",
                detail=(
                    f"Classified as '{intent.value}' "
                    f"(confidence={classification.confidence:.2f}, method=deterministic_rules)."
                ),
            )
        )

        # 1. Ordinary conversation — lightweight reply, zero Groq calls, zero incident rows.
        if intent == MessageIntent.GENERAL_CONVERSATION:
            steps.extend(
                [
                    ProcessingStep(
                        step="hindsight_recall",
                        status="skipped",
                        detail="Skipped memory recall for general conversation.",
                    ),
                    ProcessingStep(
                        step="groq_analysis",
                        status="skipped",
                        detail="Skipped LLM analysis for general conversation to avoid unnecessary calls.",
                    ),
                    ProcessingStep(
                        step="incident_persistence",
                        status="skipped",
                        detail="No incident created for ordinary conversation.",
                    ),
                    ProcessingStep(
                        step="hindsight_retain",
                        status="skipped",
                        detail="Ordinary conversation is not retained in Hindsight memory.",
                    ),
                ]
            )
            reply = (
                "Hello! Describe an operational issue, security alert, suspicious activity, "
                "system failure, threat advisory, or paste sanitized error logs. SENTINEL will "
                "automatically classify your message, check your organization's Hindsight memory "
                f"bank ({bank_id}), run Groq analysis, and track confirmed incidents automatically."
            )
            log_audit_event(
                "message.processed",
                organization_id=organization_id,
                intent=intent.value,
                incident_created=False,
                groq_called=False,
                replayed=False,
            )
            return MessageProcessResponse(
                message_id=message_id,
                intent=intent,
                confidence=classification.confidence,
                matched_signals=classification.matched_signals,
                organization_id=organization_id,
                hindsight_bank_id=bank_id,
                processing_steps=steps,
                reply=reply,
                incident_created=False,
                incident_id=None,
                incident=None,
                analysis=None,
                replayed=False,
                groq_called=False,
                hindsight_recalled=False,
                memory_retained=False,
                warnings=warnings,
                provider_status=self._provider_status(),
                created_at=now,
            )

        # 2. Follow-up messages & incident updates — preserve incident context, no duplicate incidents.
        if intent in (MessageIntent.FOLLOW_UP_MESSAGE, MessageIntent.INCIDENT_UPDATE):
            if context_incident is None:
                steps.extend(
                    [
                        ProcessingStep(
                            step="hindsight_recall",
                            status="skipped",
                            detail="No incident_id was attached for contextual follow-up/update.",
                        ),
                        ProcessingStep(
                            step="groq_analysis",
                            status="skipped",
                            detail="Skipped re-analysis because no target incident is attached.",
                        ),
                        ProcessingStep(
                            step="incident_persistence",
                            status="skipped",
                            detail="Did not create a duplicate incident for follow-up/update text.",
                        ),
                        ProcessingStep(
                            step="hindsight_retain",
                            status="skipped",
                            detail="Only verified engineer resolutions are retained in Hindsight memory.",
                        ),
                    ]
                )
                return MessageProcessResponse(
                    message_id=message_id,
                    intent=intent,
                    confidence=classification.confidence,
                    matched_signals=classification.matched_signals,
                    organization_id=organization_id,
                    hindsight_bank_id=bank_id,
                    processing_steps=steps,
                    reply=(
                        f"Your message looks like a {_format_intent_name(intent)}, so no new "
                        "incident was created. Select an existing incident above to attach this "
                        "follow-up or update directly to its context."
                    ),
                    incident_created=False,
                    incident_id=None,
                    incident=None,
                    analysis=None,
                    replayed=False,
                    groq_called=False,
                    hindsight_recalled=False,
                    memory_retained=False,
                    warnings=warnings,
                    provider_status=self._provider_status(),
                    created_at=now,
                )

            safe_ctx_incident = sanitize_incident_for_role(context_incident, role)
            hindsight_recalled = False
            groq_called = False
            analysis: AnalysisResponse | None = self._repo.get_latest_analysis(
                context_incident.incident_id,
                user_id=user_id,
                organization_id=organization_id,
            )

            if intent == MessageIntent.INCIDENT_UPDATE and classification.has_log_evidence:
                enriched_incident = context_incident.model_copy(
                    update={
                        "description": f"{context_incident.description}\n[Update]: {display_message}"[:5000],
                        "error_logs": (
                            f"{context_incident.error_logs}\n{sanitized_logs or sanitized_message}"[:20000]
                        ),
                    }
                )
                analysis = self._agent.analyze_incident(
                    enriched_incident,
                    AnalyzeIncidentRequest(
                        memory_enabled=payload.memory_enabled,
                        include_reflect=payload.include_reflect,
                    ),
                    user_id=user_id,
                    persist=True,
                )
                groq_called = True
                hindsight_recalled = payload.memory_enabled and (
                    _enum_val(analysis.analysis_status) != AnalysisStatus.DEGRADED_NO_MEMORY.value
                )
                warnings.extend(analysis.warnings)
                steps.append(
                    ProcessingStep(
                        step="hindsight_recall",
                        status=(
                            "skipped"
                            if not payload.memory_enabled
                            else "completed"
                            if hindsight_recalled
                            else "degraded"
                        ),
                        detail=(
                            f"Recalled {len(analysis.recalled_memories)} historical record(s)."
                            if hindsight_recalled
                            else "Memory recall was disabled or unavailable."
                        ),
                    )
                )
                steps.append(
                    ProcessingStep(
                        step="groq_analysis",
                        status=(
                            "failed"
                            if _enum_val(analysis.analysis_status) == AnalysisStatus.FAILED.value
                            else "completed"
                        ),
                        detail=(
                            "Re-analyzed attached incident with new update evidence."
                            if _enum_val(analysis.analysis_status) != AnalysisStatus.FAILED.value
                            else "Groq analysis failed for update evidence; no hypotheses fabricated."
                        ),
                    )
                )
                reply = (
                    f"Attached update to existing incident '{safe_ctx_incident.title}' "
                    f"(no duplicate created). {analysis.summary}"
                )
            else:
                recalled_summaries: list[str] = []
                if payload.memory_enabled:
                    recall_res = self._agent._memory.recall(
                        RecallQuery(
                            organization_id=str(organization_id),
                            query=f"{redact_for_external(context_incident.service_name)} {display_message}"[:600],
                            service_name=redact_for_external(context_incident.service_name),
                            max_results=5,
                            memory_enabled=True,
                        )
                    )
                    warnings.extend(recall_res.warnings)
                    if recall_res.status == MemoryOperationStatus.SUCCESS:
                        hindsight_recalled = True
                        recalled_summaries = [
                            redact_for_external(m.text)[:160] for m in recall_res.memories[:3]
                        ]
                        steps.append(
                            ProcessingStep(
                                step="hindsight_recall",
                                status="completed",
                                detail=f"Checked bank '{bank_id}' and found {len(recall_res.memories)} match(es).",
                            )
                        )
                    else:
                        steps.append(
                            ProcessingStep(
                                step="hindsight_recall",
                                status="degraded",
                                detail=f"Hindsight recall returned status '{recall_res.status.value}'.",
                            )
                        )
                else:
                    steps.append(
                        ProcessingStep(
                            step="hindsight_recall",
                            status="skipped",
                            detail="Hindsight recall disabled by caller.",
                        )
                    )
                steps.append(
                    ProcessingStep(
                        step="groq_analysis",
                        status="skipped",
                        detail="Reused existing persisted incident analysis without extra LLM call.",
                    )
                )
                summary_line = (
                    f"Latest persisted analysis ({analysis.analysis_status}): {analysis.summary}"
                    if analysis is not None
                    else "No AI analysis has been persisted for this incident yet."
                )
                memory_line = (
                    f" Hindsight returned {len(recalled_summaries)} related precedent(s)."
                    if recalled_summaries
                    else ""
                )
                reply = (
                    f"Context preserved for '{safe_ctx_incident.title}' "
                    f"(status: {safe_ctx_incident.status}). {summary_line}{memory_line}"
                )

            steps.extend(
                [
                    ProcessingStep(
                        step="incident_persistence",
                        status="skipped",
                        detail="No duplicate incident created; linked to existing incident context.",
                    ),
                    ProcessingStep(
                        step="hindsight_retain",
                        status="skipped",
                        detail="Only verified engineer resolutions via Feedback are retained in Hindsight.",
                    ),
                ]
            )
            return MessageProcessResponse(
                message_id=message_id,
                intent=intent,
                confidence=classification.confidence,
                matched_signals=classification.matched_signals,
                organization_id=organization_id,
                hindsight_bank_id=bank_id,
                processing_steps=steps,
                reply=reply,
                incident_created=False,
                incident_id=safe_ctx_incident.incident_id,
                incident=safe_ctx_incident,
                analysis=analysis,
                replayed=False,
                groq_called=groq_called,
                hindsight_recalled=hindsight_recalled,
                memory_retained=False,
                warnings=warnings,
                provider_status=self._provider_status(),
                created_at=now,
            )

        # 3. Incident-creating intents — auto-create (idempotent), recall Hindsight, run Groq, persist.
        assert intent in INCIDENT_CREATING_INTENTS
        inferred_service = infer_service_name(sanitized_message, payload.service_name)
        inferred_severity = infer_severity(intent, sanitized_message, sanitized_logs)
        description_text = sanitized_message
        if len(description_text) < 10:
            description_text = f"{_format_intent_name(intent)} reported: {description_text}"
        error_logs_text = (sanitized_logs or sanitized_message)[:20000]

        create_req = IncidentCreateRequest(
            organization_id=organization_id,
            title=build_incident_title(intent, sanitized_message),
            service_name=inferred_service,
            environment=payload.environment,
            description=description_text[:5000],
            error_logs=error_logs_text,
            reported_severity=inferred_severity,
            metadata={
                "intake_source": "auto_message_trigger",
                "message_intent": intent.value,
                "classification_method": "deterministic_rules",
            },
        )

        replayed = False
        if idempotency_key is not None:
            created, replayed = self._repo.create_incident_idempotent(
                user_id,
                create_req,
                idempotency_key=f"msg-{idempotency_key}",
                request_fingerprint=fingerprint,
            )
        else:
            created = self._repo.create_incident(user_id, create_req)

        incident_created = not replayed
        steps.append(
            ProcessingStep(
                step="incident_persistence",
                status="completed",
                detail=(
                    f"Replayed existing incident {created.incident_id} (duplicate prevented)."
                    if replayed
                    else f"Automatically created incident {created.incident_id} ({intent.value})."
                ),
            )
        )

        # Prevent duplicate Groq calls when an idempotent incident replay already has persisted analysis.
        existing_analysis = (
            self._repo.get_latest_analysis(
                created.incident_id,
                user_id=user_id,
                organization_id=organization_id,
            )
            if replayed
            else None
        )
        groq_called = False
        hindsight_recalled = False
        if existing_analysis is not None:
            analysis = existing_analysis
            steps.extend(
                [
                    ProcessingStep(
                        step="hindsight_recall",
                        status="skipped",
                        detail="Reused persisted analysis from prior idempotent request.",
                    ),
                    ProcessingStep(
                        step="groq_analysis",
                        status="skipped",
                        detail="Prevented duplicate Groq call by returning persisted analysis.",
                    ),
                ]
            )
            warnings.extend(analysis.warnings)
        else:
            analysis = self._agent.analyze_incident(
                created,
                AnalyzeIncidentRequest(
                    memory_enabled=payload.memory_enabled,
                    include_reflect=payload.include_reflect,
                ),
                user_id=user_id,
                persist=True,
            )
            groq_called = True
            hindsight_recalled = payload.memory_enabled and (
                _enum_val(analysis.analysis_status) != AnalysisStatus.DEGRADED_NO_MEMORY.value
            )
            warnings.extend(analysis.warnings)
            steps.append(
                ProcessingStep(
                    step="hindsight_recall",
                    status=(
                        "skipped"
                        if not payload.memory_enabled
                        else "completed"
                        if (
                            _enum_val(analysis.analysis_status) != AnalysisStatus.DEGRADED_NO_MEMORY.value
                            and not any(
                                "unavailable" in w.lower() or "failed" in w.lower()
                                for w in analysis.warnings
                                if "hindsight" in w.lower()
                            )
                        )
                        else "degraded"
                    ),
                    detail=(
                        "Hindsight recall disabled by caller."
                        if not payload.memory_enabled
                        else (
                            f"Queried bank '{bank_id}' ({len(analysis.recalled_memories)} match(es))."
                            if hindsight_recalled
                            else f"Hindsight recall degraded/unavailable for bank '{bank_id}'."
                        )
                    ),
                )
            )
            steps.append(
                ProcessingStep(
                    step="groq_analysis",
                    status=(
                        "failed"
                        if _enum_val(analysis.analysis_status) == AnalysisStatus.FAILED.value
                        else "completed"
                    ),
                    detail=(
                        f"Completed using model '{analysis.model_used}'."
                        if _enum_val(analysis.analysis_status) != AnalysisStatus.FAILED.value
                        else "Groq analysis failed; deterministic log signatures preserved."
                    ),
                )
            )

        steps.append(
            ProcessingStep(
                step="hindsight_retain",
                status="skipped",
                detail=(
                    "Unverified incident reports and AI hypotheses are never retained as confirmed "
                    "root causes. Submit verified resolution feedback to retain in Hindsight."
                ),
            )
        )

        # Refresh incident row so returned severity/status reflects analysis update.
        refreshed_incident = (
            self._repo.get_incident(
                created.incident_id,
                user_id=user_id,
                organization_id=organization_id,
            )
            or created
        )
        safe_incident = sanitize_incident_for_role(refreshed_incident, role)

        label = _format_intent_name(intent)
        if _enum_val(analysis.analysis_status) == AnalysisStatus.FAILED.value:
            reply = (
                f"Detected {label} and saved incident #{str(safe_incident.incident_id)[:8]} "
                f"for '{safe_incident.service_name}'. Automated Groq analysis could not complete "
                "at this time; deterministic log evidence was saved for engineer review."
            )
        else:
            reply = (
                f"Detected {label} and saved incident #{str(safe_incident.incident_id)[:8]} "
                f"for '{safe_incident.service_name}' (severity: {analysis.severity}). "
                f"{analysis.summary}"
            )

        log_audit_event(
            "message.processed",
            organization_id=organization_id,
            incident_id=safe_incident.incident_id,
            intent=intent.value,
            incident_created=incident_created,
            groq_called=groq_called,
            replayed=replayed,
            analysis_status=_enum_val(analysis.analysis_status),
        )
        return MessageProcessResponse(
            message_id=message_id,
            intent=intent,
            confidence=classification.confidence,
            matched_signals=classification.matched_signals,
            organization_id=organization_id,
            hindsight_bank_id=bank_id,
            processing_steps=steps,
            reply=reply,
            incident_created=incident_created,
            incident_id=safe_incident.incident_id,
            incident=safe_incident,
            analysis=analysis,
            replayed=replayed,
            groq_called=groq_called,
            hindsight_recalled=hindsight_recalled,
            memory_retained=False,
            warnings=warnings,
            provider_status=self._provider_status(),
            created_at=now,
        )
