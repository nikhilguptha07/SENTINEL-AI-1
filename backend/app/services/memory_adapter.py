"""Adapter interface and implementations for Nagarjuna's Hindsight memory module."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from threading import RLock
from typing import Protocol
from uuid import uuid4

from backend.app.core.config import Settings
from backend.app.core.sanitization import redact_for_external
from memory import (
    FeedbackMemoryPayload,
    HindsightMemoryClient,
    MemoryOperationStatus,
    MemoryRecord,
    RecallQuery,
    RecallResult,
    ReflectQuery,
    ReflectResult,
    RetainResult,
    build_org_bank_id,
    is_verified_resolution,
    recall_similar_incidents,
    reflect_incident_patterns,
    retain_verified_feedback,
)
from memory.bank_status import BankStatusCache, BankStatusCheckResult, check_bank_exists
from memory.feedback import format_feedback_narrative


class MemoryAdapter(Protocol):
    """Contract isolating backend orchestration from Hindsight implementation details."""

    def bank_id_for_org(self, organization_id: str) -> str:
        """Return deterministic organization-scoped Hindsight bank identifier."""

    def get_bank_status(self, organization_id: str) -> BankStatusCheckResult:
        """Perform a cached read-only existence check for one organization's bank."""

    def recall(self, query: RecallQuery) -> RecallResult:
        """Recall relevant historical incidents for the organization."""

    def reflect(self, query: ReflectQuery) -> ReflectResult:
        """Synthesize cross-incident patterns from recalled historical evidence."""

    def retain_feedback(
        self,
        payload: FeedbackMemoryPayload,
        *,
        document_id: str | None = None,
    ) -> RetainResult:
        """Persist verified engineer feedback into the organization's memory bank."""


def _sanitize_feedback_payload(payload: FeedbackMemoryPayload) -> FeedbackMemoryPayload:
    """Redact secrets, PII, and client IPs before retaining engineer feedback in Hindsight."""
    return payload.model_copy(
        update={
            "service_name": redact_for_external(payload.service_name),
            "symptoms": redact_for_external(payload.symptoms),
            "confirmed_root_cause": (
                redact_for_external(payload.confirmed_root_cause)
                if payload.confirmed_root_cause
                else None
            ),
            "successful_fix": (
                redact_for_external(payload.successful_fix) if payload.successful_fix else None
            ),
            "failed_fixes": [redact_for_external(item) for item in payload.failed_fixes],
            "engineer_notes": (
                redact_for_external(payload.engineer_notes) if payload.engineer_notes else None
            ),
        }
    )


class HindsightMemoryAdapter:
    """Adapter delegating to Nagarjuna's shared ``memory/`` package."""

    def __init__(
        self,
        settings: Settings,
        client: HindsightMemoryClient | None = None,
        status_cache: BankStatusCache | None = None,
    ) -> None:
        self._owns_client = client is None
        self._status_cache = status_cache
        self._client = client or HindsightMemoryClient(
            api_key=settings.hindsight_api_key,
            base_url=settings.hindsight_base_url,
            timeout=settings.hindsight_timeout_seconds,
            max_attempts=settings.hindsight_max_attempts,
        )

    def close(self) -> None:
        """Close the owned Hindsight client session when request-scoped."""
        if self._owns_client:
            self._client.close()

    def bank_id_for_org(self, organization_id: str) -> str:
        return build_org_bank_id(organization_id)

    def get_bank_status(self, organization_id: str) -> BankStatusCheckResult:
        bank_id = self.bank_id_for_org(organization_id)
        return check_bank_exists(
            bank_id,
            client=self._client,
            cache=self._status_cache,
        )

    def recall(self, query: RecallQuery) -> RecallResult:
        bank_id = self.bank_id_for_org(query.organization_id)
        if not query.memory_enabled:
            return RecallResult(
                status=MemoryOperationStatus.SKIPPED_DISABLED,
                bank_id=bank_id,
                memories=[],
            )
        try:
            return recall_similar_incidents(query, client=self._client)
        except Exception:
            return RecallResult(
                status=MemoryOperationStatus.FAILED,
                bank_id=bank_id,
                memories=[],
                warnings=["Hindsight recall failed unexpectedly; continuing without memory."],
            )

    def reflect(self, query: ReflectQuery) -> ReflectResult:
        bank_id = self.bank_id_for_org(query.organization_id)
        if not query.memory_enabled:
            return ReflectResult(
                status=MemoryOperationStatus.SKIPPED_DISABLED,
                bank_id=bank_id,
                insight_text=None,
            )
        try:
            return reflect_incident_patterns(query, client=self._client)
        except Exception:
            return ReflectResult(
                status=MemoryOperationStatus.FAILED,
                bank_id=bank_id,
                insight_text=None,
                warnings=["Hindsight reflect failed unexpectedly; continuing without reflection."],
            )

    def retain_feedback(
        self,
        payload: FeedbackMemoryPayload,
        *,
        document_id: str | None = None,
    ) -> RetainResult:
        bank_id = self.bank_id_for_org(payload.organization_id)
        sanitized_payload = _sanitize_feedback_payload(payload)
        try:
            return retain_verified_feedback(
                sanitized_payload,
                client=self._client,
                document_id=document_id,
            )
        except Exception:
            return RetainResult(
                status=MemoryOperationStatus.FAILED,
                bank_id=bank_id,
                document_id=None,
                warnings=["Hindsight retain failed unexpectedly; feedback saved to database only."],
            )


class MockMemoryAdapter:
    """Temporary organization-isolated in-memory adapter until feature/memory is merged.

    Never fabricates memories when a bank is empty, strictly honors ``memory_enabled=False``,
    and redacts secrets/PII before storing verified feedback narratives.
    """

    def __init__(self) -> None:
        self._lock = RLock()
        self._banks: dict[str, list[MemoryRecord]] = {}

    def bank_id_for_org(self, organization_id: str) -> str:
        return build_org_bank_id(organization_id)

    def get_bank_status(self, organization_id: str) -> BankStatusCheckResult:
        bank_id = self.bank_id_for_org(organization_id)
        return BankStatusCheckResult(
            bank_id=bank_id,
            provider_key_configured=False,
            bank_exists=None,
            checked_at=datetime.now(timezone.utc),
        )

    @staticmethod
    def _tokenize(text: str) -> set[str]:
        return {tok for tok in re.findall(r"[a-z0-9_-]{3,}", text.lower())}

    def _score_record(self, query: RecallQuery, record: MemoryRecord) -> float:
        query_tokens = self._tokenize(f"{query.service_name or ''} {query.query}")
        record_tokens = self._tokenize(f"{record.service_name or ''} {record.text}")
        if not query_tokens or not record_tokens:
            return 0.0
        overlap = len(query_tokens & record_tokens) / max(len(query_tokens), 1)
        service_bonus = (
            0.25
            if query.service_name
            and record.service_name
            and query.service_name.lower() == record.service_name.lower()
            else 0.0
        )
        return round(min(1.0, overlap + service_bonus), 4)

    def recall(self, query: RecallQuery) -> RecallResult:
        bank_id = self.bank_id_for_org(query.organization_id)
        if not query.memory_enabled:
            return RecallResult(
                status=MemoryOperationStatus.SKIPPED_DISABLED,
                bank_id=bank_id,
                memories=[],
            )
        with self._lock:
            records = list(self._banks.get(bank_id, []))

        scored: list[MemoryRecord] = []
        for record in records:
            if (
                query.service_name
                and record.service_name
                and query.service_name.lower() != record.service_name.lower()
            ):
                continue
            score = self._score_record(query, record)
            if score > 0.0:
                scored.append(record.model_copy(update={"relevance_score": score}))

        scored.sort(
            key=lambda rec: (rec.relevance_score or 0.0, rec.recorded_at or datetime.min.replace(tzinfo=timezone.utc)),
            reverse=True,
        )
        return RecallResult(
            status=MemoryOperationStatus.SUCCESS,
            bank_id=bank_id,
            memories=scored[: query.max_results],
            warnings=[],
        )

    def reflect(self, query: ReflectQuery) -> ReflectResult:
        bank_id = self.bank_id_for_org(query.organization_id)
        if not query.memory_enabled:
            return ReflectResult(
                status=MemoryOperationStatus.SKIPPED_DISABLED,
                bank_id=bank_id,
                insight_text=None,
            )
        recall_res = self.recall(
            RecallQuery(
                organization_id=query.organization_id,
                query=query.query,
                service_name=query.service_name,
                max_results=5,
                memory_enabled=True,
            )
        )
        if not recall_res.memories:
            return ReflectResult(
                status=MemoryOperationStatus.SUCCESS,
                bank_id=bank_id,
                insight_text=None,
                warnings=[],
            )

        verified_causes: list[str] = []
        failed_fixes: list[str] = []
        successful_fixes: list[str] = []
        for mem in recall_res.memories:
            for line in mem.text.splitlines():
                if line.startswith("[VERIFIED ROOT CAUSE]"):
                    verified_causes.append(line.replace("[VERIFIED ROOT CAUSE]", "").strip())
                elif line.startswith("[SUCCESSFUL FIX]"):
                    successful_fixes.append(line.replace("[SUCCESSFUL FIX]", "").strip())
                elif line.startswith("[FAILED FIX - AVOID]"):
                    failed_fixes.append(line.replace("[FAILED FIX - AVOID]", "").strip())

        parts = [f"Across {len(recall_res.memories)} prior incident record(s) in {bank_id}:"]
        if verified_causes:
            parts.append(f"Confirmed root cause pattern: {verified_causes[0]}")
        if failed_fixes:
            parts.append(f"Avoid previously ineffective step: {failed_fixes[0]}")
        if successful_fixes:
            parts.append(f"Previously verified fix: {successful_fixes[0]}")
        return ReflectResult(
            status=MemoryOperationStatus.SUCCESS,
            bank_id=bank_id,
            insight_text=" ".join(parts),
            warnings=[],
        )

    def retain_feedback(
        self,
        payload: FeedbackMemoryPayload,
        *,
        document_id: str | None = None,
    ) -> RetainResult:
        bank_id = self.bank_id_for_org(payload.organization_id)
        sanitized = _sanitize_feedback_payload(payload)
        narrative = format_feedback_narrative(sanitized)
        verified_resolution = is_verified_resolution(sanitized)
        doc_id = (
            document_id
            or (f"sentinel-fb-{sanitized.feedback_id}" if sanitized.feedback_id else None)
            or f"mock_mem_{uuid4().hex[:10]}"
        )
        tags = [
            f"service:{redact_for_external(sanitized.service_name)}",
            f"env:{redact_for_external(sanitized.environment)}",
            f"outcome:{redact_for_external(sanitized.outcome)}",
            "verified:true" if verified_resolution else "verified:false",
            "epistemic:verified" if verified_resolution else "epistemic:hypothesis",
        ]
        metadata: dict[str, object] = {
            "incident_id": sanitized.incident_id,
            "organization_id": sanitized.organization_id,
            "outcome": sanitized.outcome,
            "verified": verified_resolution,
        }
        if sanitized.feedback_id:
            metadata["feedback_id"] = sanitized.feedback_id
        record = MemoryRecord(
            memory_id=doc_id,
            incident_ref=sanitized.incident_id,
            service_name=sanitized.service_name,
            text=narrative,
            outcome=sanitized.outcome,
            relevance_score=None,
            verified=verified_resolution,
            tags=tags,
            metadata=metadata,
            recorded_at=sanitized.verified_at,
        )
        with self._lock:
            bank = self._banks.setdefault(bank_id, [])
            # Mirror Hindsight's document_id upsert semantics: replace prior record with same ID.
            for idx, existing in enumerate(bank):
                if existing.memory_id == doc_id:
                    bank[idx] = record
                    break
            else:
                bank.append(record)
        return RetainResult(
            status=MemoryOperationStatus.SUCCESS,
            bank_id=bank_id,
            document_id=doc_id,
            warnings=[],
        )
