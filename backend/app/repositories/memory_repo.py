"""Thread-safe in-memory repository for offline tests and local development."""

from __future__ import annotations

from datetime import datetime, timedelta
from threading import RLock
from typing import Any
from uuid import UUID, uuid4

from backend.app.core.errors import AppError
from backend.app.core.sanitization import (
    redact_for_external,
    sanitize_analysis_response,
    sanitize_feedback_create_request,
    sanitize_incident_create_request,
)
from backend.app.schemas.analysis import AnalysisResponse
from backend.app.schemas.common import (
    IncidentStatus,
    MemoryOperation,
    OrgRole,
    RetentionJobStatus,
    Severity,
    utc_now,
)
from backend.app.schemas.feedback import (
    FeedbackCreateRequest,
    FeedbackRecordItem,
    FeedbackRetentionJob,
)
from backend.app.schemas.incidents import IncidentCreateRequest, IncidentListItem, IncidentResponse
from backend.app.schemas.memories import MemoryReferenceItem, MetricsResponse, SeverityBreakdown
from memory import build_org_bank_id


class InMemoryIncidentRepository:
    """In-memory implementation of ``IncidentRepository`` with strict user/org isolation."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._memberships: dict[UUID, set[UUID]] = {}
        self._member_roles: dict[tuple[UUID, UUID], str] = {}
        self._org_metadata: dict[UUID, tuple[str | None, bool]] = {}
        self._incidents: dict[UUID, IncidentResponse] = {}
        self._analyses: dict[UUID, AnalysisResponse] = {}
        self._analysis_orgs: dict[UUID, UUID] = {}
        self._analyses_by_incident: dict[UUID, list[UUID]] = {}
        self._feedback_by_id: dict[UUID, FeedbackRecordItem] = {}
        self._feedback_orgs: dict[UUID, UUID] = {}
        self._feedback_incidents: dict[UUID, UUID] = {}
        self._feedback_by_incident: dict[UUID, list[UUID]] = {}
        self._memory_refs_by_incident: dict[UUID, list[MemoryReferenceItem]] = {}
        self._memory_refs_by_org: dict[UUID, list[MemoryReferenceItem]] = {}
        self._feedback_by_org: dict[UUID, list[UUID]] = {}
        self._retention_jobs_by_id: dict[UUID, FeedbackRetentionJob] = {}
        self._retention_job_by_key: dict[tuple[UUID, str], UUID] = {}
        self._retention_job_by_feedback: dict[UUID, UUID] = {}
        self._incident_idempotency: dict[tuple[UUID, str], tuple[str, UUID, datetime]] = {}

    def add_membership(
        self,
        user_id: UUID,
        organization_id: UUID,
        role: str = OrgRole.MEMBER.value,
        *,
        name: str | None = None,
        is_demo: bool = False,
    ) -> None:
        """Register an organization membership with server-validated role."""
        validated_role = OrgRole(role).value
        with self._lock:
            self._memberships.setdefault(user_id, set()).add(organization_id)
            self._member_roles[(user_id, organization_id)] = validated_role
            if name is not None or is_demo:
                self._org_metadata[organization_id] = (name, is_demo)

    def is_org_member(self, user_id: UUID, organization_id: UUID) -> bool:
        return self.get_org_member_role(user_id, organization_id) is not None

    def get_org_member_role(self, user_id: UUID, organization_id: UUID) -> str | None:
        with self._lock:
            if organization_id not in self._memberships.get(user_id, set()):
                return None
            return self._member_roles.get((user_id, organization_id), OrgRole.MEMBER.value)

    def _require_org_member(self, user_id: UUID | None, organization_id: UUID) -> None:
        if user_id is None or not self.is_org_member(user_id, organization_id):
            raise AppError(
                status_code=403,
                code="FORBIDDEN",
                message="You do not have access to this organization.",
            )

    def _resolve_authorized_org_ids(
        self,
        *,
        user_id: UUID | None,
        organization_id: UUID | None,
    ) -> set[UUID]:
        if user_id is None:
            raise AppError(
                status_code=403,
                code="FORBIDDEN",
                message="Verified user identity is required for database operations.",
            )
        if organization_id is not None:
            self._require_org_member(user_id, organization_id)
            return {organization_id}
        return set(self.get_user_organization_ids(user_id))

    def get_user_organization_ids(self, user_id: UUID) -> list[UUID]:
        return [item["organization_id"] for item in self.get_user_organizations(user_id)]

    def get_user_organizations(self, user_id: UUID) -> list[dict[str, Any]]:
        role_rank = {
            OrgRole.OWNER.value: 3,
            OrgRole.ADMIN.value: 2,
            OrgRole.MEMBER.value: 1,
        }
        with self._lock:
            org_ids = list(self._memberships.get(user_id, set()))
            rows: list[dict[str, Any]] = []
            for oid in org_ids:
                role = self._member_roles.get((user_id, oid), OrgRole.MEMBER.value)
                name, is_demo = self._org_metadata.get(oid, (None, False))
                rows.append(
                    {
                        "organization_id": oid,
                        "name": name,
                        "role": role,
                        "is_demo": is_demo,
                        "hindsight_bank_id": build_org_bank_id(str(oid)),
                    }
                )
        rows.sort(
            key=lambda item: (
                1 if item["is_demo"] else 0,
                -role_rank.get(str(item["role"]), 0),
                str(item["organization_id"]),
            )
        )
        return rows

    def create_incident(self, user_id: UUID, payload: IncidentCreateRequest) -> IncidentResponse:
        self._require_org_member(user_id, payload.organization_id)
        safe_payload = sanitize_incident_create_request(payload)
        now = utc_now()
        incident = IncidentResponse(
            incident_id=uuid4(),
            organization_id=safe_payload.organization_id,
            created_by=user_id,
            title=safe_payload.title,
            service_name=safe_payload.service_name,
            environment=safe_payload.environment,
            description=safe_payload.description,
            error_logs=safe_payload.error_logs,
            reported_severity=safe_payload.reported_severity,
            classified_severity=None,
            status=IncidentStatus.OPEN,
            metadata=dict(safe_payload.metadata),
            created_at=now,
            updated_at=now,
        )
        with self._lock:
            self._incidents[incident.incident_id] = incident
        return incident

    def create_incident_idempotent(
        self,
        user_id: UUID,
        payload: IncidentCreateRequest,
        *,
        idempotency_key: str,
        request_fingerprint: str,
        ttl_seconds: int = 86400,
        now: datetime | None = None,
    ) -> tuple[IncidentResponse, bool]:
        self._require_org_member(user_id, payload.organization_id)
        current_time = now or utc_now()
        safe_payload = sanitize_incident_create_request(payload)
        key = (safe_payload.organization_id, idempotency_key)
        with self._lock:
            existing = self._incident_idempotency.get(key)
            if existing is not None:
                stored_fp, existing_inc_id, expires_at = existing
                if expires_at > current_time:
                    if stored_fp != request_fingerprint:
                        raise AppError(
                            status_code=409,
                            code="IDEMPOTENCY_CONFLICT",
                            message=(
                                "Idempotency-Key was already used with a different request payload "
                                "for this organization."
                            ),
                        )
                    existing_inc = self._incidents.get(existing_inc_id)
                    if existing_inc is not None:
                        return existing_inc, True
                # Expired or orphaned entry: replace atomically under lock.
                self._incident_idempotency.pop(key, None)

            incident = IncidentResponse(
                incident_id=uuid4(),
                organization_id=safe_payload.organization_id,
                created_by=user_id,
                title=safe_payload.title,
                service_name=safe_payload.service_name,
                environment=safe_payload.environment,
                description=safe_payload.description,
                error_logs=safe_payload.error_logs,
                reported_severity=safe_payload.reported_severity,
                classified_severity=None,
                status=IncidentStatus.OPEN,
                metadata=dict(safe_payload.metadata),
                created_at=current_time,
                updated_at=current_time,
            )
            self._incidents[incident.incident_id] = incident
            self._incident_idempotency[key] = (
                request_fingerprint,
                incident.incident_id,
                current_time + timedelta(seconds=max(ttl_seconds, 60)),
            )
            return incident, False

    def get_incident(
        self,
        incident_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID | None = None,
    ) -> IncidentResponse | None:
        allowed_orgs = self._resolve_authorized_org_ids(
            user_id=user_id,
            organization_id=organization_id,
        )
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident is None or incident.organization_id not in allowed_orgs:
                return None
            return incident

    def list_incidents(
        self,
        *,
        user_id: UUID,
        organization_ids: list[UUID],
        service_name: str | None = None,
        status: str | None = None,
        severity: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[IncidentListItem], int]:
        if user_id is None:
            raise AppError(403, "FORBIDDEN", "Verified user identity is required.")
        for org_id in organization_ids:
            self._require_org_member(user_id, org_id)
        allowed_orgs = set(organization_ids)
        with self._lock:
            rows = [
                inc for inc in self._incidents.values() if inc.organization_id in allowed_orgs
            ]
            if service_name:
                rows = [inc for inc in rows if inc.service_name == service_name]
            if status:
                rows = [
                    inc
                    for inc in rows
                    if getattr(inc.status, "value", inc.status) == status
                ]
            if severity:
                rows = [
                    inc
                    for inc in rows
                    if getattr(
                        inc.classified_severity or inc.reported_severity or Severity.MEDIUM.value,
                        "value",
                        inc.classified_severity or inc.reported_severity or Severity.MEDIUM.value,
                    )
                    == severity
                ]
            rows.sort(key=lambda inc: inc.created_at, reverse=True)
            total = len(rows)
            sliced = rows[offset : offset + limit]
            items = [
                IncidentListItem(
                    incident_id=inc.incident_id,
                    title=inc.title,
                    service_name=inc.service_name,
                    environment=inc.environment,
                    severity=inc.classified_severity or inc.reported_severity or Severity.MEDIUM,
                    status=inc.status,
                    created_at=inc.created_at,
                    updated_at=inc.updated_at,
                )
                for inc in sliced
            ]
            return items, total

    def update_incident_after_analysis(
        self,
        incident_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID,
        classified_severity: str,
        new_status: str | None = None,
    ) -> IncidentResponse | None:
        self._require_org_member(user_id, organization_id)
        with self._lock:
            existing = self._incidents.get(incident_id)
            if existing is None or existing.organization_id != organization_id:
                return None
            updated = existing.model_copy(
                update={
                    "classified_severity": Severity(classified_severity).value,
                    "status": IncidentStatus(new_status).value if new_status else existing.status,
                    "updated_at": utc_now(),
                }
            )
            self._incidents[incident_id] = updated
            return updated

    def update_incident_status(
        self,
        incident_id: UUID,
        status: str,
        *,
        user_id: UUID,
        organization_id: UUID,
    ) -> IncidentResponse | None:
        self._require_org_member(user_id, organization_id)
        with self._lock:
            existing = self._incidents.get(incident_id)
            if existing is None or existing.organization_id != organization_id:
                return None
            updated = existing.model_copy(
                update={
                    "status": IncidentStatus(status).value,
                    "updated_at": utc_now(),
                }
            )
            self._incidents[incident_id] = updated
            return updated

    def save_analysis(
        self,
        organization_id: UUID,
        analysis: AnalysisResponse,
        *,
        user_id: UUID,
    ) -> AnalysisResponse:
        self._require_org_member(user_id, organization_id)
        with self._lock:
            incident = self._incidents.get(analysis.incident_id)
            if incident is None or incident.organization_id != organization_id:
                raise AppError(
                    status_code=404,
                    code="NOT_FOUND",
                    message="Incident not found in target organization.",
                )
            safe_analysis = sanitize_analysis_response(analysis)
            self._analyses[safe_analysis.analysis_id] = safe_analysis
            self._analysis_orgs[safe_analysis.analysis_id] = organization_id
            self._analyses_by_incident.setdefault(safe_analysis.incident_id, []).append(
                safe_analysis.analysis_id
            )
        return safe_analysis

    def get_latest_analysis(
        self,
        incident_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID | None = None,
    ) -> AnalysisResponse | None:
        allowed_orgs = self._resolve_authorized_org_ids(
            user_id=user_id,
            organization_id=organization_id,
        )
        with self._lock:
            ids = self._analyses_by_incident.get(incident_id, [])
            if not ids:
                return None
            fallback: AnalysisResponse | None = None
            for analysis_id in reversed(ids):
                candidate = self._analyses.get(analysis_id)
                cand_org = self._analysis_orgs.get(analysis_id)
                if candidate is None or cand_org not in allowed_orgs:
                    continue
                if fallback is None:
                    fallback = candidate
                if getattr(candidate.analysis_status, "value", candidate.analysis_status) != "failed":
                    return candidate
            return fallback

    def get_analysis(
        self,
        analysis_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID | None = None,
    ) -> AnalysisResponse | None:
        allowed_orgs = self._resolve_authorized_org_ids(
            user_id=user_id,
            organization_id=organization_id,
        )
        with self._lock:
            candidate = self._analyses.get(analysis_id)
            cand_org = self._analysis_orgs.get(analysis_id)
            if candidate is None or cand_org not in allowed_orgs:
                return None
            return candidate

    def save_feedback(
        self,
        *,
        organization_id: UUID,
        incident_id: UUID,
        user_id: UUID,
        payload: FeedbackCreateRequest,
        retained_in_memory: bool,
    ) -> FeedbackRecordItem:
        self._require_org_member(user_id, organization_id)
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident is None or incident.organization_id != organization_id:
                raise AppError(
                    status_code=404,
                    code="NOT_FOUND",
                    message="Incident not found in target organization.",
                )
            if payload.analysis_id is not None:
                analysis = self._analyses.get(payload.analysis_id)
                analysis_org = self._analysis_orgs.get(payload.analysis_id)
                if (
                    analysis is None
                    or analysis.incident_id != incident_id
                    or analysis_org != organization_id
                ):
                    raise AppError(
                        status_code=404,
                        code="NOT_FOUND",
                        message="Referenced analysis was not found for this incident.",
                    )
            safe_payload = sanitize_feedback_create_request(payload)
            record = FeedbackRecordItem(
                feedback_id=uuid4(),
                analysis_id=safe_payload.analysis_id,
                outcome=safe_payload.outcome,
                confirmed_root_cause=safe_payload.confirmed_root_cause,
                successful_fix=safe_payload.successful_fix,
                failed_fixes=list(safe_payload.failed_fixes),
                recommendation_helpful=safe_payload.recommendation_helpful,
                engineer_notes=safe_payload.engineer_notes,
                retained_in_memory=retained_in_memory,
                created_at=utc_now(),
            )
            self._feedback_by_id[record.feedback_id] = record
            self._feedback_orgs[record.feedback_id] = organization_id
            self._feedback_incidents[record.feedback_id] = incident_id
            self._feedback_by_incident.setdefault(incident_id, []).append(record.feedback_id)
            self._feedback_by_org.setdefault(organization_id, []).append(record.feedback_id)
        return record

    def mark_feedback_memory_retained(
        self,
        feedback_id: UUID,
        *,
        organization_id: UUID,
        user_id: UUID,
    ) -> FeedbackRecordItem | None:
        self._require_org_member(user_id, organization_id)
        with self._lock:
            existing = self._feedback_by_id.get(feedback_id)
            if existing is None or self._feedback_orgs.get(feedback_id) != organization_id:
                return None
            updated = existing.model_copy(update={"retained_in_memory": True})
            self._feedback_by_id[feedback_id] = updated
            return updated

    def list_feedback_for_incident(
        self,
        incident_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID | None = None,
    ) -> list[FeedbackRecordItem]:
        allowed_orgs = self._resolve_authorized_org_ids(
            user_id=user_id,
            organization_id=organization_id,
        )
        with self._lock:
            results: list[FeedbackRecordItem] = []
            for fb_id in self._feedback_by_incident.get(incident_id, []):
                fb = self._feedback_by_id.get(fb_id)
                fb_org = self._feedback_orgs.get(fb_id)
                if fb is None or fb_org not in allowed_orgs:
                    continue
                results.append(fb)
            return results

    def save_memory_reference(
        self,
        *,
        organization_id: UUID,
        incident_id: UUID,
        bank_id: str,
        operation: str,
        hindsight_document_id: str | None,
        verified: bool,
        summary: str | None,
        user_id: UUID,
        feedback_id: UUID | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> MemoryReferenceItem:
        del bank_id, metadata
        self._require_org_member(user_id, organization_id)
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident is None or incident.organization_id != organization_id:
                raise AppError(
                    status_code=404,
                    code="NOT_FOUND",
                    message="Incident not found in target organization.",
                )
            if feedback_id is not None:
                if (
                    self._feedback_orgs.get(feedback_id) != organization_id
                    or self._feedback_incidents.get(feedback_id) != incident_id
                ):
                    raise AppError(
                        status_code=404,
                        code="NOT_FOUND",
                        message="Feedback record not found in target incident/organization.",
                    )
            item = MemoryReferenceItem(
                memory_reference_id=uuid4(),
                feedback_id=feedback_id,
                operation=MemoryOperation(operation),
                hindsight_document_id=hindsight_document_id,
                verified=verified,
                summary=redact_for_external(summary) if summary is not None else None,
                created_at=utc_now(),
            )
            self._memory_refs_by_incident.setdefault(incident_id, []).append(item)
            self._memory_refs_by_org.setdefault(organization_id, []).append(item)
        return item

    def list_memory_references(
        self,
        incident_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID | None = None,
    ) -> list[MemoryReferenceItem]:
        allowed_orgs = self._resolve_authorized_org_ids(
            user_id=user_id,
            organization_id=organization_id,
        )
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident is None or incident.organization_id not in allowed_orgs:
                return []
            return list(self._memory_refs_by_incident.get(incident_id, []))

    def claim_feedback_retention_job(
        self,
        *,
        organization_id: UUID,
        incident_id: UUID,
        feedback_id: UUID,
        user_id: UUID,
        idempotency_key: str,
        hindsight_document_id: str,
        worker_id: str,
        lease_seconds: int = 30,
        now: datetime | None = None,
    ) -> tuple[FeedbackRetentionJob, str | None]:
        self._require_org_member(user_id, organization_id)
        current_time = now or utc_now()
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident is None or incident.organization_id != organization_id:
                raise AppError(404, "NOT_FOUND", "Incident not found in target organization.")
            if (
                self._feedback_orgs.get(feedback_id) != organization_id
                or self._feedback_incidents.get(feedback_id) != incident_id
            ):
                raise AppError(404, "NOT_FOUND", "Feedback record not found for incident.")

            existing_id = self._retention_job_by_key.get(
                (organization_id, idempotency_key)
            ) or self._retention_job_by_feedback.get(feedback_id)
            if existing_id is not None:
                job = self._retention_jobs_by_id[existing_id]
                if job.feedback_id != feedback_id:
                    raise AppError(
                        409,
                        "CONFLICT",
                        "Idempotency key belongs to a different feedback record.",
                    )
                if job.status == RetentionJobStatus.COMPLETED.value:
                    return job, None
                if (
                    job.status == RetentionJobStatus.CLAIMED.value
                    and job.lease_expires_at is not None
                    and job.lease_expires_at > current_time
                ):
                    return job, None

                claim_token = f"claim_{uuid4().hex}"
                updated = job.model_copy(
                    update={
                        "status": RetentionJobStatus.CLAIMED.value,
                        "claim_token": claim_token,
                        "claimed_by_worker": worker_id,
                        "lease_expires_at": current_time + timedelta(seconds=lease_seconds),
                        "attempt_count": job.attempt_count + 1,
                        "updated_at": current_time,
                    }
                )
                self._retention_jobs_by_id[updated.job_id] = updated
                return updated, claim_token

            claim_token = f"claim_{uuid4().hex}"
            created = FeedbackRetentionJob(
                job_id=uuid4(),
                organization_id=organization_id,
                incident_id=incident_id,
                feedback_id=feedback_id,
                idempotency_key=idempotency_key,
                hindsight_document_id=hindsight_document_id,
                status=RetentionJobStatus.CLAIMED,
                claim_token=claim_token,
                claimed_by_worker=worker_id,
                lease_expires_at=current_time + timedelta(seconds=lease_seconds),
                attempt_count=1,
                last_error=None,
                memory_reference_id=None,
                created_at=current_time,
                updated_at=current_time,
            )
            self._retention_jobs_by_id[created.job_id] = created
            self._retention_job_by_key[(organization_id, idempotency_key)] = created.job_id
            self._retention_job_by_feedback[feedback_id] = created.job_id
            return created, claim_token

    def complete_feedback_retention_job(
        self,
        *,
        job_id: UUID,
        organization_id: UUID,
        feedback_id: UUID,
        user_id: UUID,
        claim_token: str,
        hindsight_document_id: str,
        memory_reference_id: str | None,
        now: datetime | None = None,
    ) -> FeedbackRetentionJob:
        self._require_org_member(user_id, organization_id)
        current_time = now or utc_now()
        with self._lock:
            job = self._retention_jobs_by_id.get(job_id)
            if (
                job is None
                or job.organization_id != organization_id
                or job.feedback_id != feedback_id
            ):
                raise AppError(404, "NOT_FOUND", "Retention job not found.")
            if (
                job.status != RetentionJobStatus.CLAIMED.value
                or job.claim_token != claim_token
                or job.lease_expires_at is None
                or job.lease_expires_at <= current_time
            ):
                raise AppError(
                    409,
                    "STALE_WORKER_CLAIM",
                    "Retention job lease expired or was claimed by another worker.",
                )

            updated = job.model_copy(
                update={
                    "status": RetentionJobStatus.COMPLETED.value,
                    "claim_token": None,
                    "lease_expires_at": None,
                    "hindsight_document_id": hindsight_document_id,
                    "memory_reference_id": memory_reference_id,
                    "last_error": None,
                    "updated_at": current_time,
                }
            )
            self._retention_jobs_by_id[job_id] = updated
            return updated

    def finalize_feedback_retention_job(
        self,
        *,
        job_id: UUID,
        organization_id: UUID,
        incident_id: UUID,
        feedback_id: UUID,
        user_id: UUID,
        claim_token: str,
        bank_id: str,
        hindsight_document_id: str,
        verified: bool,
        summary: str | None,
        metadata: dict[str, Any] | None = None,
        existing_memory_reference_id: str | None = None,
        now: datetime | None = None,
    ) -> tuple[FeedbackRetentionJob, str]:
        self._require_org_member(user_id, organization_id)
        current_time = now or utc_now()
        with self._lock:
            job = self._retention_jobs_by_id.get(job_id)
            if (
                job is None
                or job.organization_id != organization_id
                or job.feedback_id != feedback_id
            ):
                raise AppError(404, "NOT_FOUND", "Retention job not found.")
            if (
                job.incident_id != incident_id
                or job.status != RetentionJobStatus.CLAIMED.value
                or job.claim_token != claim_token
                or job.lease_expires_at is None
                or job.lease_expires_at <= current_time
            ):
                raise AppError(
                    409,
                    "STALE_WORKER_CLAIM",
                    "Retention job lease expired or was claimed by another worker.",
                )

            existing_fb = self._feedback_by_id.get(feedback_id)
            if existing_fb is None or self._feedback_orgs.get(feedback_id) != organization_id:
                raise AppError(
                    409,
                    "DATABASE_RECONCILIATION_FAILED",
                    "Feedback update affected zero rows during retention finalization.",
                )

            existing_ref = next(
                (
                    ref
                    for ref in reversed(self._memory_refs_by_incident.get(incident_id, []))
                    if ref.feedback_id == feedback_id
                    and getattr(ref.operation, "value", ref.operation)
                    == MemoryOperation.RETAIN.value
                ),
                None,
            )
            created_ref: MemoryReferenceItem | None = None
            if existing_ref is None:
                if existing_memory_reference_id is not None:
                    raise AppError(
                        409,
                        "DATABASE_RECONCILIATION_FAILED",
                        "Referenced memory audit record no longer exists; retention was not finalized.",
                    )
                created_ref = self.save_memory_reference(
                    organization_id=organization_id,
                    incident_id=incident_id,
                    feedback_id=feedback_id,
                    bank_id=bank_id,
                    operation=MemoryOperation.RETAIN.value,
                    hindsight_document_id=hindsight_document_id,
                    verified=verified,
                    summary=summary,
                    user_id=user_id,
                    metadata=metadata,
                )
            elif existing_memory_reference_id is not None and existing_memory_reference_id not in (
                existing_ref.hindsight_document_id,
                str(existing_ref.memory_reference_id),
            ):
                raise AppError(
                    409,
                    "DATABASE_RECONCILIATION_FAILED",
                    "Referenced memory audit record does not match persisted feedback reference.",
                )

            resolved_mem_ref_id = (
                existing_memory_reference_id
                or (
                    (existing_ref.hindsight_document_id or str(existing_ref.memory_reference_id))
                    if existing_ref is not None
                    else None
                )
                or hindsight_document_id
                or (str(created_ref.memory_reference_id) if created_ref is not None else "")
            )

            updated_fb = self.mark_feedback_memory_retained(
                feedback_id,
                organization_id=organization_id,
                user_id=user_id,
            )
            if updated_fb is None:
                if created_ref is not None:
                    self._memory_refs_by_incident[incident_id] = [
                        ref
                        for ref in self._memory_refs_by_incident.get(incident_id, [])
                        if ref.memory_reference_id != created_ref.memory_reference_id
                    ]
                    self._memory_refs_by_org[organization_id] = [
                        ref
                        for ref in self._memory_refs_by_org.get(organization_id, [])
                        if ref.memory_reference_id != created_ref.memory_reference_id
                    ]
                raise AppError(
                    409,
                    "DATABASE_RECONCILIATION_FAILED",
                    "Feedback update affected zero rows during retention finalization.",
                )

            updated_job = job.model_copy(
                update={
                    "status": RetentionJobStatus.COMPLETED.value,
                    "claim_token": None,
                    "lease_expires_at": None,
                    "hindsight_document_id": hindsight_document_id,
                    "memory_reference_id": resolved_mem_ref_id,
                    "last_error": None,
                    "updated_at": current_time,
                }
            )
            self._retention_jobs_by_id[job_id] = updated_job
            return updated_job, resolved_mem_ref_id

    def fail_feedback_retention_job(
        self,
        *,
        job_id: UUID,
        organization_id: UUID,
        feedback_id: UUID,
        user_id: UUID,
        claim_token: str,
        error_message: str,
        now: datetime | None = None,
    ) -> FeedbackRetentionJob:
        self._require_org_member(user_id, organization_id)
        current_time = now or utc_now()
        with self._lock:
            job = self._retention_jobs_by_id.get(job_id)
            if (
                job is None
                or job.organization_id != organization_id
                or job.feedback_id != feedback_id
            ):
                raise AppError(404, "NOT_FOUND", "Retention job not found.")
            if (
                job.status != RetentionJobStatus.CLAIMED.value
                or job.claim_token != claim_token
                or job.lease_expires_at is None
                or job.lease_expires_at <= current_time
            ):
                raise AppError(
                    409,
                    "STALE_WORKER_CLAIM",
                    "Retention job claim is no longer active.",
                )
            updated = job.model_copy(
                update={
                    "status": RetentionJobStatus.RETRY_PENDING.value,
                    "claim_token": None,
                    "lease_expires_at": None,
                    "last_error": redact_for_external(error_message)[:500],
                    "updated_at": current_time,
                }
            )
            self._retention_jobs_by_id[job_id] = updated
            return updated

    def get_feedback_retention_job(
        self,
        *,
        organization_id: UUID,
        feedback_id: UUID,
        user_id: UUID,
    ) -> FeedbackRetentionJob | None:
        self._require_org_member(user_id, organization_id)
        with self._lock:
            job_id = self._retention_job_by_feedback.get(feedback_id)
            if job_id is None:
                return None
            job = self._retention_jobs_by_id.get(job_id)
            if job is None or job.organization_id != organization_id:
                return None
            return job

    def get_metrics(
        self,
        organization_id: UUID,
        *,
        user_id: UUID,
    ) -> MetricsResponse:
        self._require_org_member(user_id, organization_id)
        with self._lock:
            org_incidents = [
                inc for inc in self._incidents.values() if inc.organization_id == organization_id
            ]
            resolved_count = sum(
                1
                for inc in org_incidents
                if getattr(inc.status, "value", inc.status) == IncidentStatus.RESOLVED.value
            )
            counts = {
                Severity.CRITICAL.value: 0,
                Severity.HIGH.value: 0,
                Severity.MEDIUM.value: 0,
                Severity.LOW.value: 0,
            }
            for inc in org_incidents:
                sev = inc.classified_severity or inc.reported_severity
                sev_val = getattr(sev, "value", sev) if sev is not None else None
                if sev_val is not None and sev_val in counts:
                    counts[sev_val] += 1

            org_refs = self._memory_refs_by_org.get(organization_id, [])
            verified_retained = sum(
                1
                for ref in org_refs
                if getattr(ref.operation, "value", ref.operation) == MemoryOperation.RETAIN.value
                and ref.verified
            )
            org_feedback_ids = self._feedback_by_org.get(organization_id, [])
            org_feedback = [
                self._feedback_by_id[fb_id]
                for fb_id in org_feedback_ids
                if fb_id in self._feedback_by_id
            ]
            helpful_count = sum(1 for fb in org_feedback if fb.recommendation_helpful is True)

            return MetricsResponse(
                organization_id=organization_id,
                total_incidents=len(org_incidents),
                resolved_incidents=resolved_count,
                verified_memories_retained=verified_retained,
                severity_breakdown=SeverityBreakdown(**counts),
                helpful_feedback_count=helpful_count,
                total_feedback_count=len(org_feedback),
                generated_at=utc_now(),
            )
