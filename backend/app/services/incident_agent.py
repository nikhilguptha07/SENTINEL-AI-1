"""Core SENTINEL AI agent orchestrating log analysis, Hindsight memory, Groq, and DB persistence."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from uuid import UUID, uuid4

from backend.app.core.errors import AppError
from backend.app.core.logging import log_audit_event
from backend.app.core.sanitization import (
    extract_log_signatures,
    redact_for_external,
    sanitize_analysis_response,
    sanitize_feedback_create_request,
)
from backend.app.repositories.base import IncidentRepository
from backend.app.schemas.analysis import (
    AnalysisResponse,
    AnalyzeIncidentRequest,
    EvidenceReference,
    RecalledMemoryItem,
    RecommendedAction,
    RootCauseHypothesis,
)
from backend.app.schemas.common import (
    AnalysisStatus,
    EvidenceType,
    IncidentStatus,
    MemoryOperation,
    RetentionJobStatus,
    Severity,
    utc_now,
)
from backend.app.schemas.feedback import FeedbackCreateRequest, FeedbackResponse
from backend.app.schemas.incidents import IncidentResponse
from backend.app.schemas.memories import (
    DemoCompareResponse,
    IncidentMemoriesResponse,
    ObservableDifferences,
)
from backend.app.services.groq_service import GroqIncidentAnalyzer, GroqProviderError
from backend.app.services.memory_adapter import MemoryAdapter
from memory import (
    FeedbackMemoryPayload,
    MemoryOperationStatus,
    RecallQuery,
    ReflectQuery,
    is_verified_resolution,
)


def _enum_val(value: Any) -> Any:
    return getattr(value, "value", value)


def build_feedback_idempotency_key(
    organization_id: UUID,
    incident_id: UUID,
    payload: FeedbackCreateRequest,
) -> str:
    """Build a stable deterministic idempotency key for a feedback submission."""
    canonical = json.dumps(
        {
            "organization_id": str(organization_id),
            "incident_id": str(incident_id),
            "analysis_id": str(payload.analysis_id) if payload.analysis_id else None,
            "outcome": str(_enum_val(payload.outcome)),
            "confirmed_root_cause": (payload.confirmed_root_cause or "").strip() or None,
            "successful_fix": (payload.successful_fix or "").strip() or None,
            "failed_fixes": [item.strip() for item in payload.failed_fixes if item.strip()],
            "recommendation_helpful": payload.recommendation_helpful,
            "engineer_notes": (payload.engineer_notes or "").strip() or None,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return f"fb_{hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:32]}"


def build_feedback_document_id(feedback_id: UUID) -> str:
    """Build a deterministic Hindsight document_id tied to a single feedback record."""
    return f"sentinel-fb-{feedback_id}"


class IncidentAgentService:
    """Coordinates incident analysis, DB-backed feedback retention jobs, and memory comparisons."""

    def __init__(
        self,
        repository: IncidentRepository,
        memory_adapter: MemoryAdapter,
        groq_analyzer: GroqIncidentAnalyzer,
    ) -> None:
        self._repo = repository
        self._memory = memory_adapter
        self._groq = groq_analyzer

    @staticmethod
    def _build_memory_query(incident: IncidentResponse) -> str:
        log_excerpt = redact_for_external(incident.error_logs)[:600]
        return (
            f"{redact_for_external(incident.service_name)} "
            f"{redact_for_external(incident.title)} "
            f"{redact_for_external(incident.description[:300])} "
            f"{log_excerpt}"
        ).strip()

    @staticmethod
    def _build_log_evidence(error_logs: str) -> list[EvidenceReference]:
        sigs = extract_log_signatures(error_logs)
        return [
            EvidenceReference(
                type=EvidenceType.LOG_SIGNATURE,
                reference_id=item["reference_id"],
                excerpt=item["excerpt"],
                timestamp=item["timestamp"],
            )
            for item in sigs
        ]

    @staticmethod
    def _normalize_service_name(service_name: str) -> str:
        return re.sub(r"[\s_]+", "-", service_name.strip().lower()).strip("-")

    @staticmethod
    def _signature_kinds(error_logs: str) -> set[str]:
        kinds: set[str] = set()
        for sig in extract_log_signatures(error_logs):
            ref_id = sig.get("reference_id", "")
            parts = ref_id.split("_", 3)
            if len(parts) == 4 and parts[3] != "excerpt":
                kinds.add(parts[3])
        return kinds

    def _detect_duplicate_incidents(
        self,
        incident: IncidentResponse,
        *,
        user_id: UUID,
    ) -> list[str]:
        """Identify active open/investigating incidents in the same org with matching service and log signatures."""
        try:
            candidates, _ = self._repo.list_incidents(
                user_id=user_id,
                organization_ids=[incident.organization_id],
                limit=50,
                offset=0,
            )
        except Exception:
            return []

        target_service = self._normalize_service_name(incident.service_name)
        target_sig_kinds = self._signature_kinds(incident.error_logs)
        target_title_tokens = {
            tok for tok in re.findall(r"[a-z0-9]{4,}", incident.title.lower())
        }
        advisories: list[str] = []

        for item in candidates:
            if item.incident_id == incident.incident_id:
                continue
            if _enum_val(item.status) not in (
                IncidentStatus.OPEN.value,
                IncidentStatus.INVESTIGATING.value,
            ):
                continue
            if self._normalize_service_name(item.service_name) != target_service:
                continue

            other_full = self._repo.get_incident(
                item.incident_id,
                user_id=user_id,
                organization_id=incident.organization_id,
            )
            if other_full is None or other_full.organization_id != incident.organization_id:
                continue

            other_sig_kinds = self._signature_kinds(other_full.error_logs)
            if target_sig_kinds and other_sig_kinds:
                if not (target_sig_kinds & other_sig_kinds):
                    continue
                advisories.append(
                    f"Potential duplicate active incident on '{target_service}': {item.incident_id}."
                )
            else:
                other_tokens = {
                    tok for tok in re.findall(r"[a-z0-9]{4,}", item.title.lower())
                }
                union = target_title_tokens | other_tokens
                similarity = (
                    len(target_title_tokens & other_tokens) / len(union) if union else 0.0
                )
                if similarity >= 0.5:
                    advisories.append(
                        f"Potential duplicate active incident on '{target_service}': {item.incident_id}."
                    )
            if len(advisories) >= 2:
                break
        return advisories

    def analyze_incident(
        self,
        incident: IncidentResponse,
        request: AnalyzeIncidentRequest,
        *,
        user_id: UUID,
        persist: bool = True,
    ) -> AnalysisResponse:
        """Execute incident analysis with strict Memory ON/OFF isolation."""
        warnings: list[str] = self._detect_duplicate_incidents(incident, user_id=user_id)
        recalled_items: list[RecalledMemoryItem] = []
        recalled_texts: list[str] = []
        evidence_refs: list[EvidenceReference] = self._build_log_evidence(incident.error_logs)
        reflection_insight: str | None = None
        degraded_no_memory = False
        org_id_str = str(incident.organization_id)
        bank_id = self._memory.bank_id_for_org(org_id_str)

        if request.memory_enabled:
            query_text = self._build_memory_query(incident)
            recall_res = self._memory.recall(
                RecallQuery(
                    organization_id=org_id_str,
                    query=query_text,
                    service_name=redact_for_external(incident.service_name),
                    max_results=request.max_recalled_memories,
                    memory_enabled=True,
                )
            )
            warnings.extend(recall_res.warnings)

            if recall_res.status in (
                MemoryOperationStatus.UNAVAILABLE,
                MemoryOperationStatus.FAILED,
            ):
                degraded_no_memory = True
            else:
                for rec in recall_res.memories[: request.max_recalled_memories]:
                    summary_text = redact_for_external(rec.text)[:400]
                    recalled_items.append(
                        RecalledMemoryItem(
                            memory_id=rec.memory_id,
                            incident_ref=rec.incident_ref,
                            service_name=(
                                redact_for_external(rec.service_name)
                                if rec.service_name is not None
                                else None
                            ),
                            summary=summary_text,
                            outcome=rec.outcome,
                            relevance_score=rec.relevance_score,
                            verified=rec.verified,
                            recorded_at=rec.recorded_at,
                        )
                    )
                    recalled_texts.append(summary_text)
                    evidence_refs.append(
                        EvidenceReference(
                            type=EvidenceType.HINDSIGHT_RECALL,
                            reference_id=rec.memory_id,
                            excerpt=summary_text[:280],
                            timestamp=rec.recorded_at or utc_now(),
                        )
                    )
                if persist:
                    verified_count = sum(1 for item in recalled_items if item.verified)
                    unverified_count = len(recalled_items) - verified_count
                    try:
                        self._repo.save_memory_reference(
                            organization_id=incident.organization_id,
                            incident_id=incident.incident_id,
                            bank_id=bank_id,
                            operation=MemoryOperation.RECALL.value,
                            hindsight_document_id=None,
                            verified=(bool(recalled_items) and unverified_count == 0),
                            summary=(
                                f"Recalled {len(recalled_items)} historical memory record(s) "
                                f"({verified_count} verified, {unverified_count} unverified)."
                            ),
                            user_id=user_id,
                            metadata={
                                "recalled_count": len(recalled_items),
                                "verified_count": verified_count,
                                "unverified_count": unverified_count,
                                "recalled_memory_ids": [item.memory_id for item in recalled_items],
                            },
                        )
                    except AppError:
                        warnings.append(
                            "Memory recall audit reference could not be persisted to database."
                        )

            if request.include_reflect and not degraded_no_memory:
                reflect_res = self._memory.reflect(
                    ReflectQuery(
                        organization_id=org_id_str,
                        query=query_text,
                        service_name=redact_for_external(incident.service_name),
                        memory_enabled=True,
                    )
                )
                warnings.extend(reflect_res.warnings)
                if reflect_res.status in (
                    MemoryOperationStatus.UNAVAILABLE,
                    MemoryOperationStatus.FAILED,
                ):
                    degraded_no_memory = True
                elif reflect_res.insight_text:
                    reflection_insight = redact_for_external(reflect_res.insight_text)
                    evidence_refs.append(
                        EvidenceReference(
                            type=EvidenceType.HINDSIGHT_REFLECT,
                            reference_id=f"reflect_{uuid4().hex[:8]}",
                            excerpt=reflection_insight[:280],
                            timestamp=utc_now(),
                        )
                    )
                    if persist:
                        try:
                            self._repo.save_memory_reference(
                                organization_id=incident.organization_id,
                                incident_id=incident.incident_id,
                                bank_id=bank_id,
                                operation=MemoryOperation.REFLECT.value,
                                hindsight_document_id=None,
                                verified=False,
                                summary=reflection_insight[:280],
                                user_id=user_id,
                                metadata={},
                            )
                        except AppError:
                            warnings.append(
                                "Memory reflect audit reference could not be persisted to database."
                            )

        now = utc_now()
        analysis_id = uuid4()

        try:
            groq_result = self._groq.analyze_incident(
                title=incident.title,
                service_name=incident.service_name,
                environment=str(_enum_val(incident.environment)),
                reported_severity=(
                    str(_enum_val(incident.reported_severity))
                    if incident.reported_severity
                    else None
                ),
                description=incident.description,
                error_logs=incident.error_logs,
                metadata=incident.metadata,
                recalled_memories_text=recalled_texts,
                reflection_insight=reflection_insight,
                memory_enabled=request.memory_enabled,
            )
            warnings.extend(groq_result.warnings)
            structured = groq_result.analysis

            summary_with_uncertainty = structured.summary
            if structured.uncertainty_explanation and (
                structured.uncertainty_explanation.lower() not in structured.summary.lower()
            ):
                summary_with_uncertainty = (
                    f"{structured.summary} Uncertainty: {structured.uncertainty_explanation}"
                )

            analysis_status = (
                AnalysisStatus.DEGRADED_NO_MEMORY
                if (request.memory_enabled and degraded_no_memory)
                else AnalysisStatus.COMPLETED
            )

            analysis = AnalysisResponse(
                analysis_id=analysis_id,
                incident_id=incident.incident_id,
                severity=structured.severity,
                summary=summary_with_uncertainty,
                root_cause_hypotheses=[
                    RootCauseHypothesis(
                        hypothesis=redact_for_external(h.hypothesis),
                        confidence=h.confidence,
                        is_verified=False,
                        rationale=redact_for_external(h.rationale),
                    )
                    for h in structured.root_cause_hypotheses
                ],
                recommended_actions=[
                    RecommendedAction(
                        step=a.step,
                        action=a.action,
                        risk_level=a.risk_level,
                        source=a.source,
                    )
                    for a in structured.recommended_actions
                ],
                recalled_memories=recalled_items if request.memory_enabled else [],
                evidence_references=evidence_refs,
                memory_enabled=request.memory_enabled,
                analysis_status=analysis_status,
                warnings=warnings,
                model_used=groq_result.model_used,
                created_at=now,
            )
        except GroqProviderError as exc:
            warnings.append(exc.safe_message)
            fallback_severity = incident.reported_severity or Severity.MEDIUM
            analysis = AnalysisResponse(
                analysis_id=analysis_id,
                incident_id=incident.incident_id,
                severity=fallback_severity,
                summary=(
                    "Automated Groq AI analysis could not complete; deterministic log signatures "
                    "were extracted for engineer review."
                ),
                root_cause_hypotheses=[],
                recommended_actions=[],
                recalled_memories=recalled_items if request.memory_enabled else [],
                evidence_references=evidence_refs,
                memory_enabled=request.memory_enabled,
                analysis_status=AnalysisStatus.FAILED,
                warnings=warnings,
                model_used=None,
                created_at=now,
            )

        analysis = sanitize_analysis_response(analysis)
        if persist:
            saved = self._repo.save_analysis(
                incident.organization_id,
                analysis,
                user_id=user_id,
            )
            if _enum_val(saved.analysis_status) != AnalysisStatus.FAILED.value:
                new_status = (
                    IncidentStatus.INVESTIGATING.value
                    if _enum_val(incident.status) == IncidentStatus.OPEN.value
                    else None
                )
                self._repo.update_incident_after_analysis(
                    incident.incident_id,
                    user_id=user_id,
                    organization_id=incident.organization_id,
                    classified_severity=str(_enum_val(saved.severity)),
                    new_status=new_status,
                )
            log_audit_event(
                "incident.analyzed",
                incident_id=incident.incident_id,
                organization_id=incident.organization_id,
                analysis_id=saved.analysis_id,
                analysis_status=saved.analysis_status,
                memory_enabled=saved.memory_enabled,
                model_used=saved.model_used,
            )
            return saved
        return analysis

    @staticmethod
    def _matches_feedback(existing: Any, payload: FeedbackCreateRequest) -> bool:
        def _norm(value: str | None) -> str | None:
            return (value or "").strip() or None

        def _norm_list(items: list[str] | None) -> list[str]:
            return [item.strip() for item in (items or []) if item and item.strip()]

        return (
            existing.analysis_id == payload.analysis_id
            and _enum_val(existing.outcome) == _enum_val(payload.outcome)
            and _norm(existing.confirmed_root_cause) == _norm(payload.confirmed_root_cause)
            and _norm(existing.successful_fix) == _norm(payload.successful_fix)
            and _norm_list(existing.failed_fixes) == _norm_list(payload.failed_fixes)
            and existing.recommendation_helpful == payload.recommendation_helpful
            and _norm(existing.engineer_notes) == _norm(payload.engineer_notes)
        )

    def _find_exact_feedback_retain_ref(
        self,
        *,
        incident: IncidentResponse,
        feedback_id: UUID,
        user_id: UUID,
    ) -> Any | None:
        refs = self._repo.list_memory_references(
            incident.incident_id,
            user_id=user_id,
            organization_id=incident.organization_id,
        )
        return next(
            (
                ref
                for ref in reversed(refs)
                if ref.feedback_id == feedback_id
                and _enum_val(ref.operation) == MemoryOperation.RETAIN.value
            ),
            None,
        )

    def process_feedback(
        self,
        incident: IncidentResponse,
        user_id: UUID,
        payload: FeedbackCreateRequest,
        *,
        worker_id: str | None = None,
        lease_seconds: int = 30,
    ) -> FeedbackResponse:
        """Persist engineer feedback and execute DB-backed, lease-fenced memory retention."""
        raw_payload = payload
        payload = sanitize_feedback_create_request(raw_payload)
        warnings: list[str] = []
        org_id_str = str(incident.organization_id)
        bank_id = self._memory.bank_id_for_org(org_id_str)
        active_worker = worker_id or f"worker_{uuid4().hex[:8]}"
        # Derive idempotency hash from pre-sanitized input so two submissions differing only by
        # redacted secrets/PII do not collide, while never persisting raw secrets.
        idempotency_key = build_feedback_idempotency_key(
            incident.organization_id,
            incident.incident_id,
            raw_payload,
        )

        outcome_check_payload = FeedbackMemoryPayload(
            organization_id=org_id_str,
            incident_id=str(incident.incident_id),
            service_name=redact_for_external(incident.service_name),
            environment=str(_enum_val(incident.environment)),
            symptoms=redact_for_external(f"{incident.title}. {incident.description[:400]}"),
            outcome=str(_enum_val(payload.outcome)),
            confirmed_root_cause=payload.confirmed_root_cause,
            successful_fix=payload.successful_fix,
            failed_fixes=payload.failed_fixes,
            engineer_notes=payload.engineer_notes,
        )
        verified_resolution = is_verified_resolution(outcome_check_payload)

        existing_history = self._repo.list_feedback_for_incident(
            incident.incident_id,
            user_id=user_id,
            organization_id=incident.organization_id,
        )
        feedback_record = None
        for fb in reversed(existing_history):
            if not self._matches_feedback(fb, payload):
                continue
            if payload.retain_in_memory:
                existing_job = self._repo.get_feedback_retention_job(
                    organization_id=incident.organization_id,
                    feedback_id=fb.feedback_id,
                    user_id=user_id,
                )
                if existing_job is not None and existing_job.idempotency_key != idempotency_key:
                    continue
            feedback_record = fb
            break
        is_duplicate_submission = feedback_record is not None

        if feedback_record is None:
            feedback_record = self._repo.save_feedback(
                organization_id=incident.organization_id,
                incident_id=incident.incident_id,
                user_id=user_id,
                payload=payload,
                retained_in_memory=False,
            )
            if verified_resolution:
                self._repo.update_incident_status(
                    incident.incident_id,
                    IncidentStatus.RESOLVED.value,
                    user_id=user_id,
                    organization_id=incident.organization_id,
                )

        if not payload.retain_in_memory:
            exact_ref = self._find_exact_feedback_retain_ref(
                incident=incident,
                feedback_id=feedback_record.feedback_id,
                user_id=user_id,
            )
            mem_ref_id = (
                (exact_ref.hindsight_document_id or str(exact_ref.memory_reference_id))
                if exact_ref is not None
                else None
            )
            if is_duplicate_submission:
                warnings.append("Duplicate feedback submission handled idempotently.")
            return FeedbackResponse(
                feedback_id=feedback_record.feedback_id,
                incident_id=incident.incident_id,
                outcome=feedback_record.outcome,
                memory_retained=bool(feedback_record.retained_in_memory),
                memory_reference_id=mem_ref_id,
                warnings=warnings,
                created_at=feedback_record.created_at,
            )

        deterministic_doc_id = build_feedback_document_id(feedback_record.feedback_id)
        job, claim_token = self._repo.claim_feedback_retention_job(
            organization_id=incident.organization_id,
            incident_id=incident.incident_id,
            feedback_id=feedback_record.feedback_id,
            user_id=user_id,
            idempotency_key=idempotency_key,
            hindsight_document_id=deterministic_doc_id,
            worker_id=active_worker,
            lease_seconds=lease_seconds,
        )

        if claim_token is None:
            if _enum_val(job.status) == RetentionJobStatus.COMPLETED.value:
                return FeedbackResponse(
                    feedback_id=feedback_record.feedback_id,
                    incident_id=incident.incident_id,
                    outcome=feedback_record.outcome,
                    memory_retained=True,
                    memory_reference_id=job.memory_reference_id or job.hindsight_document_id,
                    warnings=["Duplicate feedback submission handled idempotently."],
                    created_at=feedback_record.created_at,
                )
            return FeedbackResponse(
                feedback_id=feedback_record.feedback_id,
                incident_id=incident.incident_id,
                outcome=feedback_record.outcome,
                memory_retained=False,
                memory_reference_id=None,
                warnings=["Feedback retention is currently claimed by another active worker."],
                created_at=feedback_record.created_at,
            )

        exact_ref = self._find_exact_feedback_retain_ref(
            incident=incident,
            feedback_id=feedback_record.feedback_id,
            user_id=user_id,
        )
        memory_retained = False
        memory_reference_id: str | None = None

        if exact_ref is not None:
            # Prior attempt already saved the exact memory_references row for this feedback;
            # atomically validate the active lease, mark feedback retained, and complete the job.
            existing_ref_id = (
                exact_ref.hindsight_document_id or str(exact_ref.memory_reference_id)
            )
            try:
                _completed_job, memory_reference_id = self._repo.finalize_feedback_retention_job(
                    job_id=job.job_id,
                    organization_id=incident.organization_id,
                    incident_id=incident.incident_id,
                    feedback_id=feedback_record.feedback_id,
                    user_id=user_id,
                    claim_token=claim_token,
                    bank_id=bank_id,
                    hindsight_document_id=job.hindsight_document_id,
                    verified=bool(exact_ref.verified),
                    summary=exact_ref.summary,
                    metadata={},
                    existing_memory_reference_id=existing_ref_id,
                )
                memory_retained = True
                warnings.append("Reconciled prior feedback retention record idempotently.")
            except AppError as exc:
                if exc.code == "STALE_WORKER_CLAIM":
                    warnings.append(
                        "Worker lease expired before completion; stale completion rejected."
                    )
                else:
                    warnings.append(exc.message)
        else:
            feedback_payload = outcome_check_payload.model_copy(
                update={"feedback_id": str(feedback_record.feedback_id)}
            )
            verified_resolution = is_verified_resolution(feedback_payload)
            retain_res = self._memory.retain_feedback(
                feedback_payload,
                document_id=job.hindsight_document_id,
            )
            warnings.extend(retain_res.warnings)

            if retain_res.status == MemoryOperationStatus.SUCCESS:
                persisted_doc_id = job.hindsight_document_id
                ref_summary = (
                    "Confirmed root cause and remediation feedback retained in Hindsight."
                    if verified_resolution
                    else "Unverified engineer observation or failed-fix feedback retained in Hindsight."
                )
                ref_metadata: dict[str, Any] = {
                    "outcome": str(_enum_val(payload.outcome)),
                    "verified": verified_resolution,
                    "idempotency_key": idempotency_key,
                }
                if retain_res.operation_id:
                    ref_metadata["hindsight_operation_id"] = retain_res.operation_id
                elif retain_res.document_id and retain_res.document_id != persisted_doc_id:
                    ref_metadata["hindsight_operation_id"] = retain_res.document_id
                try:
                    _completed_job, memory_reference_id = self._repo.finalize_feedback_retention_job(
                        job_id=job.job_id,
                        organization_id=incident.organization_id,
                        incident_id=incident.incident_id,
                        feedback_id=feedback_record.feedback_id,
                        user_id=user_id,
                        claim_token=claim_token,
                        bank_id=bank_id,
                        hindsight_document_id=persisted_doc_id,
                        verified=verified_resolution,
                        summary=ref_summary,
                        metadata=ref_metadata,
                        existing_memory_reference_id=None,
                    )
                    memory_retained = True
                except AppError as exc:
                    memory_reference_id = None
                    if exc.code == "STALE_WORKER_CLAIM":
                        warnings.append(
                            "Worker lease expired before completion; stale completion rejected."
                        )
                    elif exc.code == "DATABASE_MIGRATION_REQUIRED":
                        warnings.append(exc.message)
                    elif verified_resolution:
                        warnings.append(
                            "Verified outcome retained in Hindsight, but local database audit reconciliation failed."
                        )
                    else:
                        warnings.append(
                            "Unverified feedback observation retained in Hindsight, but local database audit reconciliation failed."
                        )
            else:
                try:
                    self._repo.fail_feedback_retention_job(
                        job_id=job.job_id,
                        organization_id=incident.organization_id,
                        feedback_id=feedback_record.feedback_id,
                        user_id=user_id,
                        claim_token=claim_token,
                        error_message="; ".join(retain_res.warnings) or str(retain_res.status),
                    )
                except AppError:
                    pass

        log_audit_event(
            "incident.feedback_submitted",
            incident_id=incident.incident_id,
            organization_id=incident.organization_id,
            feedback_id=feedback_record.feedback_id,
            outcome=feedback_record.outcome,
            memory_retained=memory_retained,
        )
        return FeedbackResponse(
            feedback_id=feedback_record.feedback_id,
            incident_id=incident.incident_id,
            outcome=feedback_record.outcome,
            memory_retained=memory_retained,
            memory_reference_id=memory_reference_id,
            warnings=warnings,
            created_at=feedback_record.created_at,
        )

    def get_incident_memories(
        self,
        incident: IncidentResponse,
        *,
        user_id: UUID,
        refresh: bool = False,
    ) -> IncidentMemoriesResponse:
        """Return stored memory references and optional live recall/reflect trace."""
        org_id_str = str(incident.organization_id)
        bank_id = self._memory.bank_id_for_org(org_id_str)
        raw_items = self._repo.list_memory_references(
            incident.incident_id,
            user_id=user_id,
            organization_id=incident.organization_id,
        )
        feedback_by_id = {
            fb.feedback_id: fb
            for fb in self._repo.list_feedback_for_incident(
                incident.incident_id,
                user_id=user_id,
                organization_id=incident.organization_id,
            )
        }
        items = []
        safe_service = redact_for_external(incident.service_name)
        for ref in raw_items:
            linked_fb = feedback_by_id.get(ref.feedback_id) if ref.feedback_id else None
            updates: dict[str, Any] = {
                "incident_id": incident.incident_id,
                "service_name": safe_service,
            }
            if linked_fb is not None and _enum_val(ref.operation) == MemoryOperation.RETAIN.value:
                updates.update(
                    {
                        "confirmed_root_cause": linked_fb.confirmed_root_cause,
                        "successful_fix": linked_fb.successful_fix,
                        "failed_fixes": list(linked_fb.failed_fixes or []),
                    }
                )
            items.append(ref.model_copy(update=updates))
        live_recall: list[RecalledMemoryItem] | None = None
        live_reflect: str | None = None
        live_recall_status: str | None = None
        live_reflect_status: str | None = None
        warnings: list[str] = []

        if refresh:
            query_text = self._build_memory_query(incident)
            recall_res = self._memory.recall(
                RecallQuery(
                    organization_id=org_id_str,
                    query=query_text,
                    service_name=redact_for_external(incident.service_name),
                    max_results=5,
                    memory_enabled=True,
                )
            )
            live_recall_status = str(_enum_val(recall_res.status))
            warnings.extend(recall_res.warnings)
            live_recall = [
                RecalledMemoryItem(
                    memory_id=rec.memory_id,
                    incident_ref=rec.incident_ref,
                    service_name=(
                        redact_for_external(rec.service_name)
                        if rec.service_name is not None
                        else None
                    ),
                    summary=redact_for_external(rec.text)[:400],
                    outcome=rec.outcome,
                    relevance_score=rec.relevance_score,
                    verified=rec.verified,
                    recorded_at=rec.recorded_at,
                )
                for rec in recall_res.memories
            ]
            reflect_res = self._memory.reflect(
                ReflectQuery(
                    organization_id=org_id_str,
                    query=query_text,
                    service_name=redact_for_external(incident.service_name),
                    memory_enabled=True,
                )
            )
            live_reflect_status = str(_enum_val(reflect_res.status))
            warnings.extend(reflect_res.warnings)
            if reflect_res.insight_text:
                live_reflect = redact_for_external(reflect_res.insight_text)

        return IncidentMemoriesResponse(
            incident_id=incident.incident_id,
            bank_id=bank_id,
            items=items,
            live_recall=live_recall,
            live_reflect=live_reflect,
            live_recall_status=live_recall_status,
            live_reflect_status=live_reflect_status,
            warnings=warnings,
        )

    def compare_memory_modes(
        self,
        incident: IncidentResponse,
        *,
        user_id: UUID,
        include_reflect: bool = True,
    ) -> DemoCompareResponse:
        """Run stateless (memory OFF) and memory-augmented (memory ON) analyses on the same incident."""
        without_memory = self.analyze_incident(
            incident,
            AnalyzeIncidentRequest(
                memory_enabled=False,
                include_reflect=False,
                max_recalled_memories=5,
            ),
            user_id=user_id,
            persist=False,
        )
        with_memory = self.analyze_incident(
            incident,
            AnalyzeIncidentRequest(
                memory_enabled=True,
                include_reflect=include_reflect,
                max_recalled_memories=5,
            ),
            user_id=user_id,
            persist=False,
        )
        had_reflection = any(
            _enum_val(ref.type) == EvidenceType.HINDSIGHT_REFLECT.value
            for ref in with_memory.evidence_references
        )
        return DemoCompareResponse(
            incident_id=incident.incident_id,
            without_memory=without_memory,
            with_memory=with_memory,
            observable_differences=ObservableDifferences(
                recalled_memory_count=len(with_memory.recalled_memories),
                evidence_reference_count=len(with_memory.evidence_references),
                had_reflection_insight=had_reflection,
            ),
            generated_at=utc_now(),
        )
