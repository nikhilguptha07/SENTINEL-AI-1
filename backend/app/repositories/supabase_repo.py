"""Supabase PostgreSQL repository implementing ``IncidentRepository`` with strict tenant isolation."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from backend.app.core.config import Settings
from backend.app.core.errors import AppError
from backend.app.core.logging import log_audit_event
from backend.app.core.sanitization import (
    redact_for_external,
    redact_metadata_dict,
    sanitize_analysis_response,
    sanitize_feedback_create_request,
    sanitize_incident_create_request,
)
from backend.app.schemas.analysis import (
    AnalysisResponse,
    EvidenceReference,
    RecalledMemoryItem,
    RecommendedAction,
    RootCauseHypothesis,
)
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
from backend.app.schemas.organizations import OrganizationInvitationItem, OrganizationMemberItem


class SupabaseIncidentRepository:
    """Repository backed by Supabase PostgREST tables defined in ``database/migrations/``.

    Every operation requires a verified ``user_id`` and validates organization membership
    server-side before executing reads or writes. Note: ``create_incident`` performs
    membership validation and INSERT as separate PostgREST HTTP requests until the
    proposed atomic ``auth.uid()`` RPC is approved and added by the database owner.
    """

    def __init__(self, settings: Settings, client: Any | None = None) -> None:
        self._settings = settings
        self._client = client

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        url = (self._settings.supabase_url or "").strip()
        service_key = (self._settings.supabase_service_role_key or "").strip()
        if (
            not url
            or "your-project-ref" in url
            or not service_key
            or "your_supabase_service_role_key" in service_key
        ):
            raise AppError(
                status_code=503,
                code="DATABASE_NOT_CONFIGURED",
                message=(
                    "Supabase backend persistence requires SUPABASE_URL and "
                    "SUPABASE_SERVICE_ROLE_KEY."
                ),
            )
        from supabase import create_client

        self._client = create_client(url, service_key)
        return self._client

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
    ) -> list[str]:
        """Require verified user identity; organization_id alone never authorizes access."""
        if user_id is None:
            raise AppError(
                status_code=403,
                code="FORBIDDEN",
                message="Verified user identity is required for database operations.",
            )
        if organization_id is not None:
            self._require_org_member(user_id, organization_id)
            return [str(organization_id)]
        return [str(org_id) for org_id in self.get_user_organization_ids(user_id)]

    def _assert_incident_in_org(
        self,
        incident_id: UUID,
        organization_id: UUID,
        *,
        user_id: UUID,
    ) -> None:
        incident = self.get_incident(
            incident_id,
            user_id=user_id,
            organization_id=organization_id,
        )
        if incident is None:
            raise AppError(
                status_code=404,
                code="NOT_FOUND",
                message="Incident not found in target organization.",
            )

    @staticmethod
    def _incident_from_row(row: dict[str, Any]) -> IncidentResponse:
        return IncidentResponse(
            incident_id=UUID(str(row["id"])),
            organization_id=UUID(str(row["organization_id"])),
            created_by=UUID(str(row["created_by"])) if row.get("created_by") else None,
            title=str(row["title"]),
            service_name=str(row["service_name"]),
            environment=row["environment"],
            description=str(row["description"]),
            error_logs=str(row["error_logs"]),
            reported_severity=row.get("reported_severity"),
            classified_severity=row.get("classified_severity"),
            status=row["status"],
            metadata=row.get("metadata") or {},
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    @staticmethod
    def _analysis_from_row(row: dict[str, Any]) -> AnalysisResponse:
        return AnalysisResponse(
            analysis_id=UUID(str(row["id"])),
            incident_id=UUID(str(row["incident_id"])),
            severity=row["severity"],
            summary=str(row["summary"]),
            root_cause_hypotheses=[
                RootCauseHypothesis.model_validate(item)
                for item in (row.get("root_cause_hypotheses") or [])
            ],
            recommended_actions=[
                RecommendedAction.model_validate(item)
                for item in (row.get("recommended_actions") or [])
            ],
            recalled_memories=[
                RecalledMemoryItem.model_validate(item)
                for item in (row.get("recalled_memories") or [])
            ],
            evidence_references=[
                EvidenceReference.model_validate(item)
                for item in (row.get("evidence_references") or [])
            ],
            memory_enabled=bool(row.get("memory_enabled", True)),
            analysis_status=row["analysis_status"],
            warnings=list(row.get("warnings") or []),
            model_used=row.get("model_used"),
            created_at=row["created_at"],
        )

    @staticmethod
    def _feedback_from_row(row: dict[str, Any]) -> FeedbackRecordItem:
        return FeedbackRecordItem(
            feedback_id=UUID(str(row["id"])),
            analysis_id=UUID(str(row["analysis_id"])) if row.get("analysis_id") else None,
            outcome=row["outcome"],
            confirmed_root_cause=row.get("confirmed_root_cause"),
            successful_fix=row.get("successful_fix"),
            failed_fixes=list(row.get("failed_fixes") or []),
            recommendation_helpful=row.get("recommendation_helpful"),
            engineer_notes=row.get("engineer_notes"),
            retained_in_memory=bool(row.get("retained_in_memory", False)),
            created_at=row["created_at"],
        )

    @staticmethod
    def _retention_job_from_row(row: dict[str, Any]) -> FeedbackRetentionJob:
        return FeedbackRetentionJob(
            job_id=UUID(str(row["id"])),
            organization_id=UUID(str(row["organization_id"])),
            incident_id=UUID(str(row["incident_id"])),
            feedback_id=UUID(str(row["feedback_id"])),
            idempotency_key=str(row["idempotency_key"]),
            hindsight_document_id=str(row["hindsight_document_id"]),
            status=row["status"],
            claim_token=row.get("claim_token"),
            claimed_by_worker=row.get("claimed_by_worker"),
            lease_expires_at=row.get("lease_expires_at"),
            attempt_count=int(row.get("attempt_count", 0)),
            last_error=row.get("last_error"),
            memory_reference_id=row.get("memory_reference_id"),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def is_org_member(self, user_id: UUID, organization_id: UUID) -> bool:
        return self.get_org_member_role(user_id, organization_id) is not None

    def get_org_member_role(self, user_id: UUID, organization_id: UUID) -> str | None:
        if user_id is None:
            return None
        try:
            res = (
                self._get_client()
                .table("organization_members")
                .select("role")
                .eq("user_id", str(user_id))
                .eq("organization_id", str(organization_id))
                .limit(1)
                .execute()
            )
            if not res.data:
                return None
            raw_role = res.data[0].get("role")
            try:
                return OrgRole(str(raw_role)).value
            except ValueError:
                return None
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="get_org_member_role", error_type=type(exc).__name__, error=str(exc))
            raise AppError(503, "DATABASE_ERROR", "Failed to verify organization membership.") from None

    def get_user_organization_ids(self, user_id: UUID) -> list[UUID]:
        return [item["organization_id"] for item in self.get_user_organizations(user_id)]

    def get_user_organizations(self, user_id: UUID) -> list[dict[str, Any]]:
        """Load deterministically ranked organization memberships for ``user_id``.

        Falls back from embedded ``organizations(id, name, is_demo)`` to flat
        ``organization_members`` columns only on PostgREST schema/relation errors.
        """
        if user_id is None:
            raise AppError(403, "FORBIDDEN", "Verified user identity is required.")

        from memory import build_org_bank_id

        client = self._get_client()
        raw_rows: list[dict[str, Any]]
        try:
            res = (
                client.table("organization_members")
                .select("organization_id, role, organizations(id, name, is_demo)")
                .eq("user_id", str(user_id))
                .execute()
            )
            raw_rows = list(res.data or [])
        except Exception as exc:
            err_text = str(exc).lower()
            is_embed_error = any(
                marker in err_text
                for marker in ("pgrst200", "42703", "relationship", "is_demo", "organizations")
            )
            if not is_embed_error:
                log_audit_event(
                    "database.error",
                    operation="get_user_organizations",
                    error_type=type(exc).__name__,
                    error=str(exc),
                )
                raise AppError(503, "DATABASE_ERROR", "Failed to load user organizations.") from None
            try:
                fallback_res = (
                    client.table("organization_members")
                    .select("organization_id, role")
                    .eq("user_id", str(user_id))
                    .execute()
                )
                raw_rows = list(fallback_res.data or [])
            except Exception as fallback_exc:
                log_audit_event(
                    "database.error",
                    operation="get_user_organizations_fallback",
                    error_type=type(fallback_exc).__name__,
                    error=str(fallback_exc),
                )
                raise AppError(503, "DATABASE_ERROR", "Failed to load user organizations.") from None

        role_rank = {
            OrgRole.OWNER.value: 3,
            OrgRole.ADMIN.value: 2,
            OrgRole.MEMBER.value: 1,
        }
        items: list[dict[str, Any]] = []
        for row in raw_rows:
            raw_org_id = row.get("organization_id")
            if not raw_org_id:
                continue
            try:
                org_id = UUID(str(raw_org_id))
            except ValueError:
                continue
            try:
                role = OrgRole(str(row.get("role", "member"))).value
            except ValueError:
                continue
            embed = row.get("organizations")
            if isinstance(embed, list):
                embed = embed[0] if embed else None
            name: str | None = None
            is_demo: bool | None = None
            if isinstance(embed, dict):
                raw_name = embed.get("name")
                if isinstance(raw_name, str) and raw_name.strip():
                    name = raw_name.strip()
                if isinstance(embed.get("is_demo"), bool):
                    is_demo = embed["is_demo"]
            items.append(
                {
                    "organization_id": org_id,
                    "name": name,
                    "role": role,
                    "is_demo": bool(is_demo) if is_demo is not None else False,
                    "_demo_rank": 0 if is_demo is False else (2 if is_demo is True else 1),
                    "hindsight_bank_id": build_org_bank_id(str(org_id)),
                }
            )
        items.sort(
            key=lambda item: (
                item["_demo_rank"],
                -role_rank.get(str(item["role"]), 0),
                str(item["organization_id"]),
            )
        )
        for item in items:
            item.pop("_demo_rank", None)
        return items

    def create_incident(self, user_id: UUID, payload: IncidentCreateRequest) -> IncidentResponse:
        """Verify membership and insert sanitized incident (two PostgREST requests, not atomic)."""
        self._require_org_member(user_id, payload.organization_id)
        safe_payload = sanitize_incident_create_request(payload)
        insert_payload: dict[str, Any] = {
            "organization_id": str(safe_payload.organization_id),
            "created_by": str(user_id),
            "title": safe_payload.title,
            "service_name": safe_payload.service_name,
            "environment": str(getattr(safe_payload.environment, "value", safe_payload.environment)),
            "description": safe_payload.description,
            "error_logs": safe_payload.error_logs,
            "reported_severity": (
                str(getattr(safe_payload.reported_severity, "value", safe_payload.reported_severity))
                if safe_payload.reported_severity
                else None
            ),
            "status": IncidentStatus.OPEN.value,
            "metadata": safe_payload.metadata,
        }
        try:
            res = self._get_client().table("incidents").insert(insert_payload).execute()
            if not res.data:
                raise AppError(503, "DATABASE_ERROR", "Incident creation returned no record.")
            return self._incident_from_row(res.data[0])
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="create_incident", error_type=type(exc).__name__, error=str(exc))
            raise AppError(503, "DATABASE_ERROR", "Failed to persist incident.") from None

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
        """Atomically create or replay an incident using the PostgreSQL ``create_incident_idempotent`` RPC.

        Fail-closed if migration ``0005_incident_idempotency_keys.sql`` has not been applied;
        never substitutes non-atomic separate REST calls for idempotent creation.
        """
        self._require_org_member(user_id, payload.organization_id)
        safe_payload = sanitize_incident_create_request(payload)
        # Authoritative TTL/expiry uses PostgreSQL server clock now(); `now` is ignored on RPC.
        del now
        client = self._get_client()
        if not callable(getattr(client, "rpc", None)):
            raise AppError(
                503,
                "DATABASE_MIGRATION_REQUIRED",
                (
                    "Idempotent incident creation requires database migration "
                    "0005_incident_idempotency_keys.sql (create_incident_idempotent RPC)."
                ),
            )
        rpc_params: dict[str, Any] = {
            "p_user_id": str(user_id),
            "p_organization_id": str(safe_payload.organization_id),
            "p_idempotency_key": idempotency_key,
            "p_request_fingerprint": request_fingerprint,
            "p_title": safe_payload.title,
            "p_service_name": safe_payload.service_name,
            "p_environment": str(getattr(safe_payload.environment, "value", safe_payload.environment)),
            "p_description": safe_payload.description,
            "p_error_logs": safe_payload.error_logs,
            "p_reported_severity": (
                str(getattr(safe_payload.reported_severity, "value", safe_payload.reported_severity))
                if safe_payload.reported_severity
                else None
            ),
            "p_metadata": safe_payload.metadata,
            "p_ttl_seconds": max(int(ttl_seconds), 60),
        }
        try:
            res = client.rpc("create_incident_idempotent", rpc_params).execute()
            data = res.data
            if isinstance(data, list):
                data = data[0] if data else None
            if not isinstance(data, dict) or not isinstance(data.get("incident"), dict):
                raise AppError(
                    503,
                    "DATABASE_ERROR",
                    "Idempotent incident creation returned an invalid payload.",
                )
            return self._incident_from_row(data["incident"]), bool(data.get("replayed", False))
        except AppError:
            raise
        except Exception as exc:
            err_code, err_msg = self._extract_pg_error_info(exc)
            lowered = err_msg.lower()
            if "idempotency_conflict" in lowered:
                raise AppError(
                    status_code=409,
                    code="IDEMPOTENCY_CONFLICT",
                    message=(
                        "Idempotency-Key was already used with a different request payload "
                        "for this organization."
                    ),
                ) from None
            if "invalid_fingerprint" in lowered or err_code == "22023":
                raise AppError(
                    status_code=422,
                    code="VALIDATION_ERROR",
                    message="Invalid idempotency request fingerprint.",
                ) from None
            if "forbidden:" in lowered and (err_code == "42501" or not err_code):
                raise AppError(
                    status_code=403,
                    code="FORBIDDEN",
                    message="You do not have access to this organization.",
                ) from None
            if err_code == "PGRST202" or "could not find the function" in lowered:
                raise AppError(
                    503,
                    "DATABASE_MIGRATION_REQUIRED",
                    (
                        "Idempotent incident creation requires database migration "
                        "0005_incident_idempotency_keys.sql (create_incident_idempotent RPC)."
                    ),
                ) from None
            log_audit_event(
                "database.error",
                operation="create_incident_idempotent",
                error_type=type(exc).__name__,
                error=err_msg,
            )
            raise AppError(503, "DATABASE_ERROR", "Failed to persist idempotent incident.") from None

    def get_incident(
        self,
        incident_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID | None = None,
    ) -> IncidentResponse | None:
        org_ids = self._resolve_authorized_org_ids(
            user_id=user_id,
            organization_id=organization_id,
        )
        if not org_ids:
            return None
        try:
            res = (
                self._get_client()
                .table("incidents")
                .select("*")
                .eq("id", str(incident_id))
                .in_("organization_id", org_ids)
                .limit(1)
                .execute()
            )
            if not res.data:
                return None
            return self._incident_from_row(res.data[0])
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="get_incident", error_type=type(exc).__name__, error=str(exc))
            raise AppError(503, "DATABASE_ERROR", "Failed to retrieve incident.") from None

    @staticmethod
    def _build_severity_or_filter(severity: str) -> str:
        """Build PostgREST OR filter matching ``COALESCE(classified_severity, reported_severity, 'medium')``."""
        if severity not in {"critical", "high", "medium", "low"}:
            raise AppError(422, "VALIDATION_ERROR", "Invalid severity filter value.")
        if severity == Severity.MEDIUM.value:
            return (
                "classified_severity.eq.medium,"
                "and(classified_severity.is.null,reported_severity.eq.medium),"
                "and(classified_severity.is.null,reported_severity.is.null)"
            )
        return (
            f"classified_severity.eq.{severity},"
            f"and(classified_severity.is.null,reported_severity.eq.{severity})"
        )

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
        if not organization_ids:
            return [], 0
        try:
            query = (
                self._get_client()
                .table("incidents")
                .select("*", count="exact")
                .in_("organization_id", [str(org_id) for org_id in organization_ids])
            )
            if service_name:
                query = query.eq("service_name", service_name)
            if status:
                query = query.eq("status", status)
            if severity:
                query = query.or_(self._build_severity_or_filter(severity))

            res = (
                query.order("created_at", desc=True)
                .range(offset, offset + limit - 1)
                .execute()
            )
            rows = [self._incident_from_row(row) for row in (res.data or [])]
            res_count = getattr(res, "count", None)
            total = int(res_count) if res_count is not None else len(rows)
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
                for inc in rows
            ]
            return items, total
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="list_incidents", error_type=type(exc).__name__, error=str(exc))
            raise AppError(503, "DATABASE_ERROR", "Failed to list incidents.") from None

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
        update_data: dict[str, Any] = {
            "classified_severity": classified_severity,
            "updated_at": utc_now().isoformat(),
        }
        if new_status:
            update_data["status"] = new_status
        try:
            res = (
                self._get_client()
                .table("incidents")
                .update(update_data)
                .eq("id", str(incident_id))
                .eq("organization_id", str(organization_id))
                .execute()
            )
            if not res.data:
                return None
            return self._incident_from_row(res.data[0])
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="update_incident_after_analysis", error_type=type(exc).__name__, error=str(exc))
            raise AppError(503, "DATABASE_ERROR", "Failed to update incident severity.") from None

    def update_incident_status(
        self,
        incident_id: UUID,
        status: str,
        *,
        user_id: UUID,
        organization_id: UUID,
    ) -> IncidentResponse | None:
        self._require_org_member(user_id, organization_id)
        try:
            res = (
                self._get_client()
                .table("incidents")
                .update({"status": status, "updated_at": utc_now().isoformat()})
                .eq("id", str(incident_id))
                .eq("organization_id", str(organization_id))
                .execute()
            )
            if not res.data:
                return None
            return self._incident_from_row(res.data[0])
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="update_incident_status", error_type=type(exc).__name__, error=str(exc))
            raise AppError(503, "DATABASE_ERROR", "Failed to update incident status.") from None

    def save_analysis(
        self,
        organization_id: UUID,
        analysis: AnalysisResponse,
        *,
        user_id: UUID,
    ) -> AnalysisResponse:
        self._require_org_member(user_id, organization_id)
        self._assert_incident_in_org(
            analysis.incident_id,
            organization_id,
            user_id=user_id,
        )
        safe_analysis = sanitize_analysis_response(analysis)
        row_payload = {
            "id": str(safe_analysis.analysis_id),
            "incident_id": str(safe_analysis.incident_id),
            "organization_id": str(organization_id),
            "severity": str(getattr(safe_analysis.severity, "value", safe_analysis.severity)),
            "summary": safe_analysis.summary,
            "root_cause_hypotheses": [
                item.model_dump(mode="json") for item in safe_analysis.root_cause_hypotheses
            ],
            "recommended_actions": [
                item.model_dump(mode="json") for item in safe_analysis.recommended_actions
            ],
            "recalled_memories": [
                item.model_dump(mode="json") for item in safe_analysis.recalled_memories
            ],
            "evidence_references": [
                item.model_dump(mode="json") for item in safe_analysis.evidence_references
            ],
            "memory_enabled": safe_analysis.memory_enabled,
            "analysis_status": str(getattr(safe_analysis.analysis_status, "value", safe_analysis.analysis_status)),
            "warnings": safe_analysis.warnings,
            "model_used": safe_analysis.model_used,
            "created_at": safe_analysis.created_at.isoformat()
            if isinstance(safe_analysis.created_at, datetime)
            else str(safe_analysis.created_at),
        }
        try:
            res = self._get_client().table("incident_analyses").insert(row_payload).execute()
            if not res.data:
                raise AppError(
                    503,
                    "DATABASE_ERROR",
                    "Incident analysis persistence returned no record.",
                )
            return self._analysis_from_row(res.data[0])
        except AppError:
            raise
        except Exception as exc:
            err_code, err_msg = self._extract_pg_error_info(exc)
            log_audit_event(
                "database.error",
                operation="save_analysis",
                error_type=type(exc).__name__,
                error_code=err_code or None,
                error_message=err_msg,
            )
            raise AppError(503, "DATABASE_ERROR", "Failed to persist incident analysis.") from None

    def get_latest_analysis(
        self,
        incident_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID | None = None,
    ) -> AnalysisResponse | None:
        org_ids = self._resolve_authorized_org_ids(
            user_id=user_id,
            organization_id=organization_id,
        )
        if not org_ids:
            return None
        try:
            non_failed_res = (
                self._get_client()
                .table("incident_analyses")
                .select("*")
                .eq("incident_id", str(incident_id))
                .in_("organization_id", org_ids)
                .neq("analysis_status", "failed")
                .order("created_at", desc=True)
                .limit(1)
                .execute()
            )
            if non_failed_res.data:
                return self._analysis_from_row(non_failed_res.data[0])

            fallback_res = (
                self._get_client()
                .table("incident_analyses")
                .select("*")
                .eq("incident_id", str(incident_id))
                .in_("organization_id", org_ids)
                .order("created_at", desc=True)
                .limit(1)
                .execute()
            )
            if not fallback_res.data:
                return None
            return self._analysis_from_row(fallback_res.data[0])
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="get_latest_analysis", error_type=type(exc).__name__, error=str(exc))
            raise AppError(503, "DATABASE_ERROR", "Failed to retrieve incident analysis.") from None

    def get_analysis(
        self,
        analysis_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID | None = None,
    ) -> AnalysisResponse | None:
        org_ids = self._resolve_authorized_org_ids(
            user_id=user_id,
            organization_id=organization_id,
        )
        if not org_ids:
            return None
        try:
            res = (
                self._get_client()
                .table("incident_analyses")
                .select("*")
                .eq("id", str(analysis_id))
                .in_("organization_id", org_ids)
                .limit(1)
                .execute()
            )
            if not res.data:
                return None
            return self._analysis_from_row(res.data[0])
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="get_analysis", error_type=type(exc).__name__, error=str(exc))
            raise AppError(503, "DATABASE_ERROR", "Failed to retrieve analysis.") from None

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
        self._assert_incident_in_org(incident_id, organization_id, user_id=user_id)
        if payload.analysis_id is not None:
            linked = self.get_analysis(
                payload.analysis_id,
                user_id=user_id,
                organization_id=organization_id,
            )
            if linked is None or linked.incident_id != incident_id:
                raise AppError(
                    status_code=404,
                    code="NOT_FOUND",
                    message="Referenced analysis was not found for this incident.",
                )
        safe_payload = sanitize_feedback_create_request(payload)
        row_payload = {
            "incident_id": str(incident_id),
            "analysis_id": str(safe_payload.analysis_id) if safe_payload.analysis_id else None,
            "organization_id": str(organization_id),
            "submitted_by": str(user_id),
            "outcome": str(getattr(safe_payload.outcome, "value", safe_payload.outcome)),
            "confirmed_root_cause": safe_payload.confirmed_root_cause,
            "successful_fix": safe_payload.successful_fix,
            "failed_fixes": safe_payload.failed_fixes,
            "recommendation_helpful": safe_payload.recommendation_helpful,
            "engineer_notes": safe_payload.engineer_notes,
            "retained_in_memory": retained_in_memory,
        }
        try:
            res = self._get_client().table("incident_feedback").insert(row_payload).execute()
            if not res.data:
                raise AppError(503, "DATABASE_ERROR", "Feedback submission returned no record.")
            return self._feedback_from_row(res.data[0])
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="save_feedback", error_type=type(exc).__name__, error=str(exc))
            raise AppError(503, "DATABASE_ERROR", "Failed to save engineer feedback.") from None

    def mark_feedback_memory_retained(
        self,
        feedback_id: UUID,
        *,
        organization_id: UUID,
        user_id: UUID,
    ) -> FeedbackRecordItem | None:
        self._require_org_member(user_id, organization_id)
        try:
            res = (
                self._get_client()
                .table("incident_feedback")
                .update({"retained_in_memory": True})
                .eq("id", str(feedback_id))
                .eq("organization_id", str(organization_id))
                .execute()
            )
            if not res.data:
                return None
            return self._feedback_from_row(res.data[0])
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="mark_feedback_memory_retained", error_type=type(exc).__name__, error=str(exc))
            raise AppError(
                503,
                "DATABASE_ERROR",
                "Failed to reconcile feedback memory retention status.",
            ) from None

    def list_feedback_for_incident(
        self,
        incident_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID | None = None,
    ) -> list[FeedbackRecordItem]:
        org_ids = self._resolve_authorized_org_ids(
            user_id=user_id,
            organization_id=organization_id,
        )
        if not org_ids:
            return []
        try:
            res = (
                self._get_client()
                .table("incident_feedback")
                .select("*")
                .eq("incident_id", str(incident_id))
                .in_("organization_id", org_ids)
                .order("created_at", desc=False)
                .execute()
            )
            return [self._feedback_from_row(row) for row in (res.data or [])]
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="list_feedback_for_incident", error_type=type(exc).__name__, error=str(exc))
            raise AppError(503, "DATABASE_ERROR", "Failed to list feedback history.") from None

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
        self._require_org_member(user_id, organization_id)
        self._assert_incident_in_org(incident_id, organization_id, user_id=user_id)
        if feedback_id is not None:
            fb_res = (
                self._get_client()
                .table("incident_feedback")
                .select("id")
                .eq("id", str(feedback_id))
                .eq("incident_id", str(incident_id))
                .eq("organization_id", str(organization_id))
                .limit(1)
                .execute()
            )
            if not fb_res.data:
                raise AppError(
                    status_code=404,
                    code="NOT_FOUND",
                    message="Feedback record not found in target incident/organization.",
                )
        row_payload = {
            "organization_id": str(organization_id),
            "incident_id": str(incident_id),
            "feedback_id": str(feedback_id) if feedback_id else None,
            "bank_id": bank_id,
            "operation": operation,
            "hindsight_document_id": hindsight_document_id,
            "verified": verified,
            "summary": redact_for_external(summary) if summary is not None else None,
            "metadata": redact_metadata_dict(metadata),
        }
        try:
            res = self._get_client().table("memory_references").insert(row_payload).execute()
            if not res.data:
                raise AppError(503, "DATABASE_ERROR", "Memory reference write returned no record.")
            row = res.data[0]
            return MemoryReferenceItem(
                memory_reference_id=UUID(str(row["id"])),
                feedback_id=UUID(str(row["feedback_id"])) if row.get("feedback_id") else None,
                operation=MemoryOperation(row["operation"]),
                hindsight_document_id=row.get("hindsight_document_id"),
                verified=bool(row.get("verified", False)),
                summary=row.get("summary"),
                created_at=row["created_at"],
            )
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="save_memory_reference", error_type=type(exc).__name__, error=str(exc))
            raise AppError(503, "DATABASE_ERROR", "Failed to save memory reference.") from None

    def list_memory_references(
        self,
        incident_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID | None = None,
    ) -> list[MemoryReferenceItem]:
        org_ids = self._resolve_authorized_org_ids(
            user_id=user_id,
            organization_id=organization_id,
        )
        if not org_ids:
            return []
        try:
            res = (
                self._get_client()
                .table("memory_references")
                .select("*")
                .eq("incident_id", str(incident_id))
                .in_("organization_id", org_ids)
                .order("created_at", desc=False)
                .execute()
            )
            return [
                MemoryReferenceItem(
                    memory_reference_id=UUID(str(row["id"])),
                    feedback_id=UUID(str(row["feedback_id"])) if row.get("feedback_id") else None,
                    operation=MemoryOperation(row["operation"]),
                    hindsight_document_id=row.get("hindsight_document_id"),
                    verified=bool(row.get("verified", False)),
                    summary=row.get("summary"),
                    created_at=row["created_at"],
                )
                for row in (res.data or [])
            ]
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="list_memory_references", error_type=type(exc).__name__, error=str(exc))
            raise AppError(503, "DATABASE_ERROR", "Failed to list memory references.") from None

    @staticmethod
    def _extract_pg_error_info(exc: Exception) -> tuple[str, str]:
        """Extract structured PostgreSQL/PostgREST error code and message without substring guesses."""
        candidates: list[Any] = [exc]
        orig = getattr(exc, "orig", None)
        if orig is not None:
            candidates.append(orig)
        args = getattr(exc, "args", ())
        if isinstance(args, tuple) and args and isinstance(args[0], dict):
            candidates.append(args[0])

        code = ""
        messages: list[str] = []
        for candidate in candidates:
            if isinstance(candidate, dict):
                cand_code = candidate.get("code") or candidate.get("pgcode")
                cand_msg = candidate.get("message")
                cand_detail = candidate.get("details")
            else:
                cand_code = getattr(candidate, "code", None) or getattr(candidate, "pgcode", None)
                cand_msg = getattr(candidate, "message", None)
                cand_detail = getattr(candidate, "details", None)
            if not code and cand_code:
                code = str(cand_code).strip().upper()
            if cand_msg:
                messages.append(str(cand_msg))
            if cand_detail:
                messages.append(str(cand_detail))
        if not messages:
            messages.append(str(exc))
        return code, " ".join(part for part in messages if part)

    @staticmethod
    def _is_unique_violation_error(exc: Exception) -> bool:
        """Return True only when ``exc`` indicates a PostgreSQL 23505 unique violation."""
        candidates: list[Any] = [exc]
        orig = getattr(exc, "orig", None)
        if orig is not None:
            candidates.append(orig)
        args = getattr(exc, "args", ())
        if isinstance(args, tuple) and args and isinstance(args[0], dict):
            candidates.append(args[0])

        for candidate in candidates:
            if isinstance(candidate, dict):
                code = candidate.get("code") or candidate.get("pgcode")
            else:
                code = getattr(candidate, "code", None) or getattr(candidate, "pgcode", None)
            if str(code or "").strip() == "23505":
                return True

        combined = " ".join(
            part
            for part in (
                str(exc),
                str(getattr(exc, "message", "") or ""),
                str(getattr(exc, "details", "") or ""),
            )
            if part
        ).lower()
        return (
            "duplicate key value violates unique constraint" in combined
            or "unique constraint" in combined
        )

    def _fetch_retention_job(
        self,
        *,
        client: Any,
        organization_id: UUID,
        idempotency_key: str | None = None,
        feedback_id: UUID | None = None,
    ) -> FeedbackRetentionJob | None:
        query = (
            client.table("feedback_retention_jobs")
            .select("*")
            .eq("organization_id", str(organization_id))
        )
        if idempotency_key is not None:
            query = query.eq("idempotency_key", idempotency_key)
        if feedback_id is not None:
            query = query.eq("feedback_id", str(feedback_id))
        res = query.limit(1).execute()
        if not res.data:
            return None
        return self._retention_job_from_row(res.data[0])

    def _claim_existing_retention_job(
        self,
        *,
        client: Any,
        job: FeedbackRetentionJob,
        organization_id: UUID,
        feedback_id: UUID,
        idempotency_key: str,
        worker_id: str,
        lease_until: str,
        now_iso: str,
        current_time: datetime,
    ) -> tuple[FeedbackRetentionJob, str | None]:
        if job.feedback_id != feedback_id:
            raise AppError(409, "CONFLICT", "Idempotency key belongs to a different feedback.")
        if job.idempotency_key != idempotency_key:
            raise AppError(
                409,
                "CONFLICT",
                "Feedback already has a retention job with a different idempotency key.",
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
        cas_query = (
            client.table("feedback_retention_jobs")
            .update(
                {
                    "status": RetentionJobStatus.CLAIMED.value,
                    "claim_token": claim_token,
                    "claimed_by_worker": worker_id,
                    "lease_expires_at": lease_until,
                    "attempt_count": job.attempt_count + 1,
                    "updated_at": now_iso,
                }
            )
            .eq("id", str(job.job_id))
            .eq("organization_id", str(organization_id))
            .eq("status", str(getattr(job.status, "value", job.status)))
            .eq("attempt_count", job.attempt_count)
        )
        if job.claim_token is not None:
            cas_query = cas_query.eq("claim_token", job.claim_token)
        else:
            cas_query = cas_query.is_("claim_token", "null")
        updated_res = cas_query.execute()
        if not updated_res.data:
            latest_job = self._fetch_retention_job(
                client=client,
                organization_id=organization_id,
                idempotency_key=idempotency_key,
            )
            return (latest_job or job), None
        return self._retention_job_from_row(updated_res.data[0]), claim_token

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
        """Claim or create a retention job in ``feedback_retention_jobs`` using CAS fencing."""
        self._require_org_member(user_id, organization_id)
        self._assert_incident_in_org(incident_id, organization_id, user_id=user_id)
        current_time = now or utc_now()
        lease_until = (current_time + timedelta(seconds=lease_seconds)).isoformat()
        now_iso = current_time.isoformat()
        client = self._get_client()

        try:
            fb_res = (
                client.table("incident_feedback")
                .select("id")
                .eq("id", str(feedback_id))
                .eq("incident_id", str(incident_id))
                .eq("organization_id", str(organization_id))
                .limit(1)
                .execute()
            )
            if not fb_res.data:
                raise AppError(404, "NOT_FOUND", "Feedback record not found for incident.")

            existing_job = self._fetch_retention_job(
                client=client,
                organization_id=organization_id,
                idempotency_key=idempotency_key,
            )
            if existing_job is not None:
                return self._claim_existing_retention_job(
                    client=client,
                    job=existing_job,
                    organization_id=organization_id,
                    feedback_id=feedback_id,
                    idempotency_key=idempotency_key,
                    worker_id=worker_id,
                    lease_until=lease_until,
                    now_iso=now_iso,
                    current_time=current_time,
                )

            claim_token = f"claim_{uuid4().hex}"
            try:
                insert_res = (
                    client.table("feedback_retention_jobs")
                    .insert(
                        {
                            "organization_id": str(organization_id),
                            "incident_id": str(incident_id),
                            "feedback_id": str(feedback_id),
                            "idempotency_key": idempotency_key,
                            "hindsight_document_id": hindsight_document_id,
                            "status": RetentionJobStatus.CLAIMED.value,
                            "claim_token": claim_token,
                            "claimed_by_worker": worker_id,
                            "lease_expires_at": lease_until,
                            "attempt_count": 1,
                            "created_at": now_iso,
                            "updated_at": now_iso,
                        }
                    )
                    .execute()
                )
            except Exception as insert_exc:
                if not self._is_unique_violation_error(insert_exc):
                    raise
                concurrent_job = self._fetch_retention_job(
                    client=client,
                    organization_id=organization_id,
                    idempotency_key=idempotency_key,
                )
                if concurrent_job is None:
                    concurrent_job = self._fetch_retention_job(
                        client=client,
                        organization_id=organization_id,
                        feedback_id=feedback_id,
                    )
                if concurrent_job is None:
                    log_audit_event("database.error", operation="claim_feedback_retention_job_reconcile", error_type=type(insert_exc).__name__, error=str(insert_exc))
                    raise AppError(
                        503,
                        "DATABASE_ERROR",
                        "Failed to reconcile concurrent feedback retention job.",
                    ) from None
                return self._claim_existing_retention_job(
                    client=client,
                    job=concurrent_job,
                    organization_id=organization_id,
                    feedback_id=feedback_id,
                    idempotency_key=idempotency_key,
                    worker_id=worker_id,
                    lease_until=lease_until,
                    now_iso=now_iso,
                    current_time=current_time,
                )

            if not insert_res.data:
                raise AppError(503, "DATABASE_ERROR", "Retention job insert returned no record.")
            return self._retention_job_from_row(insert_res.data[0]), claim_token
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="claim_feedback_retention_job", error_type=type(exc).__name__, error=str(exc))
            raise AppError(
                503,
                "DATABASE_ERROR",
                "Failed to claim feedback retention job.",
            ) from None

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
        try:
            existing_res = (
                self._get_client()
                .table("feedback_retention_jobs")
                .select("*")
                .eq("id", str(job_id))
                .eq("organization_id", str(organization_id))
                .eq("feedback_id", str(feedback_id))
                .limit(1)
                .execute()
            )
            if not existing_res.data:
                raise AppError(404, "NOT_FOUND", "Retention job not found.")
            job = self._retention_job_from_row(existing_res.data[0])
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

            res = (
                self._get_client()
                .table("feedback_retention_jobs")
                .update(
                    {
                        "status": RetentionJobStatus.COMPLETED.value,
                        "claim_token": None,
                        "lease_expires_at": None,
                        "hindsight_document_id": hindsight_document_id,
                        "memory_reference_id": memory_reference_id,
                        "last_error": None,
                        "updated_at": current_time.isoformat(),
                    }
                )
                .eq("id", str(job_id))
                .eq("organization_id", str(organization_id))
                .eq("feedback_id", str(feedback_id))
                .eq("status", RetentionJobStatus.CLAIMED.value)
                .eq("claim_token", claim_token)
                .gt("lease_expires_at", current_time.isoformat())
                .execute()
            )
            if not res.data:
                raise AppError(
                    409,
                    "STALE_WORKER_CLAIM",
                    "Retention job lease expired or was claimed by another worker.",
                )
            return self._retention_job_from_row(res.data[0])
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="complete_feedback_retention_job", error_type=type(exc).__name__, error=str(exc))
            raise AppError(503, "DATABASE_ERROR", "Failed to complete retention job.") from None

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
        """Atomically complete retention via ``complete_feedback_retention_job_atomic`` PostgreSQL RPC.

        Fail-closed if migration ``0004_atomic_feedback_retention_rpc.sql`` is missing:
        never executes separate non-atomic PostgREST writes across ``memory_references``,
        ``incident_feedback``, and ``feedback_retention_jobs``.
        """
        self._require_org_member(user_id, organization_id)
        # Authoritative lease validation uses PostgreSQL server clock now(); `now` is ignored on RPC.
        del now
        client = self._get_client()
        if not callable(getattr(client, "rpc", None)):
            raise AppError(
                503,
                "DATABASE_MIGRATION_REQUIRED",
                (
                    "Atomic retention completion requires database migration "
                    "0004_atomic_feedback_retention_rpc.sql (complete_feedback_retention_job_atomic RPC)."
                ),
            )
        rpc_params: dict[str, Any] = {
            "p_job_id": str(job_id),
            "p_organization_id": str(organization_id),
            "p_incident_id": str(incident_id),
            "p_feedback_id": str(feedback_id),
            "p_claim_token": claim_token,
            "p_bank_id": bank_id,
            "p_hindsight_document_id": hindsight_document_id,
            "p_verified": bool(verified),
            "p_summary": redact_for_external(summary) if summary is not None else None,
            "p_metadata": redact_metadata_dict(metadata),
            "p_existing_memory_reference_id": existing_memory_reference_id,
        }
        try:
            res = client.rpc("complete_feedback_retention_job_atomic", rpc_params).execute()
            data = res.data
            if isinstance(data, list):
                data = data[0] if data else None
            if (
                not isinstance(data, dict)
                or not isinstance(data.get("job"), dict)
                or data.get("feedback_retained") is not True
            ):
                raise AppError(
                    409,
                    "DATABASE_RECONCILIATION_FAILED",
                    "Atomic retention RPC did not confirm feedback persistence.",
                )
            updated_job = self._retention_job_from_row(data["job"])
            mem_ref_id = str(
                data.get("memory_reference_id")
                or updated_job.memory_reference_id
                or hindsight_document_id
            )
            return updated_job, mem_ref_id
        except AppError:
            raise
        except Exception as exc:
            err_code, err_msg = self._extract_pg_error_info(exc)
            lowered = err_msg.lower()
            if "stale_worker_claim" in lowered or err_code == "40001":
                raise AppError(
                    409,
                    "STALE_WORKER_CLAIM",
                    "Retention job lease expired or was claimed by another worker.",
                ) from None
            if "missing_memory_reference" in lowered:
                raise AppError(
                    409,
                    "DATABASE_RECONCILIATION_FAILED",
                    "Referenced memory audit record no longer exists; retention was not finalized.",
                ) from None
            if "feedback_update_zero_rows" in lowered:
                raise AppError(
                    409,
                    "DATABASE_RECONCILIATION_FAILED",
                    "Feedback update affected zero rows during retention finalization.",
                ) from None
            if "retention_job_not_found" in lowered:
                raise AppError(404, "NOT_FOUND", "Retention job not found.") from None
            if err_code == "PGRST202" or "could not find the function" in lowered:
                raise AppError(
                    503,
                    "DATABASE_MIGRATION_REQUIRED",
                    (
                        "Atomic retention completion requires database migration "
                        "0004_atomic_feedback_retention_rpc.sql (complete_feedback_retention_job_atomic RPC)."
                    ),
                ) from None
            log_audit_event(
                "database.error",
                operation="finalize_feedback_retention_job",
                error_type=type(exc).__name__,
                error=err_msg,
            )
            raise AppError(
                503,
                "DATABASE_ERROR",
                "Failed to atomically complete feedback retention job.",
            ) from None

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
        try:
            res = (
                self._get_client()
                .table("feedback_retention_jobs")
                .update(
                    {
                        "status": RetentionJobStatus.RETRY_PENDING.value,
                        "claim_token": None,
                        "lease_expires_at": None,
                        "last_error": redact_for_external(error_message)[:500],
                        "updated_at": current_time.isoformat(),
                    }
                )
                .eq("id", str(job_id))
                .eq("organization_id", str(organization_id))
                .eq("feedback_id", str(feedback_id))
                .eq("status", RetentionJobStatus.CLAIMED.value)
                .eq("claim_token", claim_token)
                .gt("lease_expires_at", current_time.isoformat())
                .execute()
            )
            if not res.data:
                raise AppError(
                    409,
                    "STALE_WORKER_CLAIM",
                    "Retention job claim is no longer active.",
                )
            return self._retention_job_from_row(res.data[0])
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="fail_feedback_retention_job", error_type=type(exc).__name__, error=str(exc))
            raise AppError(503, "DATABASE_ERROR", "Failed to record retryable job failure.") from None

    def get_feedback_retention_job(
        self,
        *,
        organization_id: UUID,
        feedback_id: UUID,
        user_id: UUID,
    ) -> FeedbackRetentionJob | None:
        self._require_org_member(user_id, organization_id)
        try:
            res = (
                self._get_client()
                .table("feedback_retention_jobs")
                .select("*")
                .eq("organization_id", str(organization_id))
                .eq("feedback_id", str(feedback_id))
                .limit(1)
                .execute()
            )
            if not res.data:
                return None
            return self._retention_job_from_row(res.data[0])
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="get_feedback_retention_job", error_type=type(exc).__name__, error=str(exc))
            raise AppError(503, "DATABASE_ERROR", "Failed to load feedback retention job.") from None

    @staticmethod
    def _fetch_all_rows(query_factory: Any, *, page_size: int = 1000, max_pages: int = 50) -> list[dict[str, Any]]:
        """Paginate past PostgREST's default 1000-row response cap for exact org metrics."""
        rows: list[dict[str, Any]] = []
        for page in range(max_pages):
            query = query_factory()
            start = page * page_size
            end = start + page_size - 1
            if hasattr(query, "range"):
                res = query.range(start, end).execute()
            else:
                res = query.execute()
                return list(res.data or [])
            batch = list(res.data or [])
            rows.extend(batch)
            if len(batch) < page_size:
                break
        return rows

    def get_metrics(
        self,
        organization_id: UUID,
        *,
        user_id: UUID,
    ) -> MetricsResponse:
        self._require_org_member(user_id, organization_id)
        try:
            client = self._get_client()
            org_str = str(organization_id)
            incidents = self._fetch_all_rows(
                lambda: client.table("incidents")
                .select("status,reported_severity,classified_severity")
                .eq("organization_id", org_str)
            )
            resolved_count = sum(1 for row in incidents if row.get("status") == "resolved")
            counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for row in incidents:
                sev = row.get("classified_severity") or row.get("reported_severity")
                if sev in counts:
                    counts[sev] += 1

            mem_rows = self._fetch_all_rows(
                lambda: client.table("memory_references")
                .select("id")
                .eq("organization_id", org_str)
                .eq("operation", "retain")
                .eq("verified", True)
            )
            verified_retained = len(mem_rows)

            feedback_rows = self._fetch_all_rows(
                lambda: client.table("incident_feedback")
                .select("recommendation_helpful")
                .eq("organization_id", org_str)
            )
            helpful_count = sum(
                1 for row in feedback_rows if row.get("recommendation_helpful") is True
            )

            return MetricsResponse(
                organization_id=organization_id,
                total_incidents=len(incidents),
                resolved_incidents=resolved_count,
                verified_memories_retained=verified_retained,
                severity_breakdown=SeverityBreakdown(**counts),
                helpful_feedback_count=helpful_count,
                total_feedback_count=len(feedback_rows),
                generated_at=utc_now(),
            )
        except AppError:
            raise
        except Exception as exc:
            log_audit_event("database.error", operation="get_metrics", error_type=type(exc).__name__, error=str(exc))
            raise AppError(503, "DATABASE_ERROR", "Failed to compute organization metrics.") from None

    @staticmethod
    def _invitation_from_row(row: dict[str, Any]) -> OrganizationInvitationItem:
        return OrganizationInvitationItem(
            invitation_id=UUID(str(row["id"])),
            organization_id=UUID(str(row["organization_id"])),
            email=str(row["email"]),
            role=row["role"],
            status=row["status"],
            invited_by=UUID(str(row["invited_by"])) if row.get("invited_by") else None,
            accepted_by=UUID(str(row["accepted_by"])) if row.get("accepted_by") else None,
            accepted_at=row.get("accepted_at"),
            revoked_by=UUID(str(row["revoked_by"])) if row.get("revoked_by") else None,
            revoked_at=row.get("revoked_at"),
            expires_at=row["expires_at"],
            created_at=row["created_at"],
        )

    @staticmethod
    def _raise_missing_org_invites_migration() -> None:
        raise AppError(
            503,
            "DATABASE_MIGRATION_REQUIRED",
            (
                "Organization invitations and team management require database migration "
                "0006_organization_invitations.sql."
            ),
        ) from None

    def create_organization_invitation(
        self,
        *,
        actor_user_id: UUID,
        organization_id: UUID,
        email: str,
        role: str,
        token_hash: str,
        ttl_seconds: int = 259200,
        now: datetime | None = None,
    ) -> OrganizationInvitationItem:
        del now  # PostgreSQL server clock now() is authoritative in the RPC.
        try:
            res = (
                self._get_client()
                .rpc(
                    "create_organization_invitation_atomic",
                    {
                        "p_actor_user_id": str(actor_user_id),
                        "p_organization_id": str(organization_id),
                        "p_email": email.strip().lower(),
                        "p_role": role.strip().lower(),
                        "p_token_hash": token_hash,
                        "p_ttl_seconds": int(ttl_seconds),
                    },
                )
                .execute()
            )
            data = res.data
            if isinstance(data, list):
                data = data[0] if data else None
            if not isinstance(data, dict) or "id" not in data:
                raise AppError(503, "DATABASE_ERROR", "Invitation creation returned an invalid payload.")
            return self._invitation_from_row(data)
        except AppError:
            raise
        except Exception as exc:
            err_code, err_msg = self._extract_pg_error_info(exc)
            lowered = err_msg.lower()
            if err_code == "PGRST202" or "could not find the function" in lowered:
                self._raise_missing_org_invites_migration()
            if "already_member:" in lowered:
                raise AppError(409, "ALREADY_MEMBER", "A user with this email already belongs to this organization.") from None
            if "duplicate_invitation:" in lowered:
                raise AppError(409, "DUPLICATE_INVITATION", "An active pending invitation already exists for this email.") from None
            if "forbidden:" in lowered:
                raise AppError(403, "FORBIDDEN", "You do not have permission to invite this role.") from None
            if "org_not_found:" in lowered:
                raise AppError(404, "NOT_FOUND", "Organization not found.") from None
            if "invalid_email:" in lowered or "invalid_role:" in lowered or "invalid_token_hash:" in lowered:
                raise AppError(422, "VALIDATION_ERROR", "Invitation request parameters are invalid.") from None
            log_audit_event(
                "database.error",
                operation="create_organization_invitation",
                error_type=type(exc).__name__,
                error_code=err_code or None,
                error_message=err_msg,
            )
            raise AppError(503, "DATABASE_ERROR", "Failed to create organization invitation.") from None

    def list_organization_invitations(
        self,
        *,
        actor_user_id: UUID,
        organization_id: UUID,
        now: datetime | None = None,
    ) -> list[OrganizationInvitationItem]:
        role = self.get_org_member_role(actor_user_id, organization_id)
        if role not in (OrgRole.OWNER.value, OrgRole.ADMIN.value):
            raise AppError(403, "FORBIDDEN", "Only organization owners and admins may view invitations.")
        current_time = now or utc_now()
        try:
            res = (
                self._get_client()
                .table("organization_invitations")
                .select(
                    "id, organization_id, email, role, status, invited_by, accepted_by, "
                    "accepted_at, revoked_by, revoked_at, expires_at, created_at"
                )
                .eq("organization_id", str(organization_id))
                .eq("status", "pending")
                .gt("expires_at", current_time.isoformat())
                .order("created_at", desc=True)
                .execute()
            )
            return [self._invitation_from_row(row) for row in (res.data or [])]
        except AppError:
            raise
        except Exception as exc:
            err_code, err_msg = self._extract_pg_error_info(exc)
            lowered = err_msg.lower()
            if err_code in ("42P01", "PGRST205") or "relation \"public.organization_invitations\" does not exist" in lowered:
                self._raise_missing_org_invites_migration()
            log_audit_event(
                "database.error",
                operation="list_organization_invitations",
                error_type=type(exc).__name__,
                error_code=err_code or None,
                error_message=err_msg,
            )
            raise AppError(503, "DATABASE_ERROR", "Failed to list organization invitations.") from None

    def revoke_organization_invitation(
        self,
        *,
        actor_user_id: UUID,
        organization_id: UUID,
        invitation_id: UUID,
        now: datetime | None = None,
    ) -> OrganizationInvitationItem:
        del now  # PostgreSQL server clock now() is authoritative in the RPC.
        try:
            res = (
                self._get_client()
                .rpc(
                    "revoke_organization_invitation_atomic",
                    {
                        "p_actor_user_id": str(actor_user_id),
                        "p_organization_id": str(organization_id),
                        "p_invitation_id": str(invitation_id),
                    },
                )
                .execute()
            )
            data = res.data
            if isinstance(data, list):
                data = data[0] if data else None
            if not isinstance(data, dict) or "id" not in data:
                raise AppError(503, "DATABASE_ERROR", "Invitation revocation returned an invalid payload.")
            return self._invitation_from_row(data)
        except AppError:
            raise
        except Exception as exc:
            err_code, err_msg = self._extract_pg_error_info(exc)
            lowered = err_msg.lower()
            if err_code == "PGRST202" or "could not find the function" in lowered:
                self._raise_missing_org_invites_migration()
            if "invitation_not_found:" in lowered or "org_not_found:" in lowered:
                raise AppError(404, "INVITATION_NOT_FOUND", "Invitation was not found in this organization.") from None
            if "forbidden:" in lowered:
                raise AppError(403, "FORBIDDEN", "You do not have permission to revoke this invitation.") from None
            if "invitation_expired:" in lowered:
                raise AppError(410, "INVITATION_EXPIRED", "This invitation has already expired.") from None
            if "invitation_not_pending:" in lowered:
                raise AppError(409, "INVITATION_NOT_PENDING", "Invitation is no longer pending.") from None
            log_audit_event(
                "database.error",
                operation="revoke_organization_invitation",
                error_type=type(exc).__name__,
                error_code=err_code or None,
                error_message=err_msg,
            )
            raise AppError(503, "DATABASE_ERROR", "Failed to revoke organization invitation.") from None

    def accept_organization_invitation(
        self,
        *,
        token_hash: str,
        user_id: UUID,
        user_email: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        del now  # PostgreSQL server clock now() is authoritative in the RPC.
        try:
            res = (
                self._get_client()
                .rpc(
                    "accept_organization_invitation_atomic",
                    {
                        "p_token_hash": token_hash,
                        "p_user_id": str(user_id),
                        "p_user_email": user_email.strip().lower(),
                    },
                )
                .execute()
            )
            data = res.data
            if isinstance(data, list):
                data = data[0] if data else None
            if not isinstance(data, dict) or "organization_id" not in data or "invitation_id" not in data:
                raise AppError(503, "DATABASE_ERROR", "Invitation acceptance returned an invalid payload.")
            return {
                "invitation_id": UUID(str(data["invitation_id"])),
                "organization_id": UUID(str(data["organization_id"])),
                "organization_name": data.get("organization_name"),
                "role": str(data.get("role", OrgRole.MEMBER.value)),
                "status": "accepted",
                "replayed": bool(data.get("replayed", False)),
                "already_member": bool(data.get("already_member", False)),
            }
        except AppError:
            raise
        except Exception as exc:
            err_code, err_msg = self._extract_pg_error_info(exc)
            lowered = err_msg.lower()
            if err_code == "PGRST202" or "could not find the function" in lowered:
                self._raise_missing_org_invites_migration()
            if "invitation_email_mismatch:" in lowered:
                raise AppError(403, "INVITATION_EMAIL_MISMATCH", "This invitation does not match the signed-in email address.") from None
            if "invitation_revoked:" in lowered:
                raise AppError(403, "INVITATION_REVOKED", "This invitation has been revoked.") from None
            if "invitation_expired:" in lowered:
                raise AppError(410, "INVITATION_EXPIRED", "This invitation has expired.") from None
            if "invitation_already_used:" in lowered:
                raise AppError(409, "INVITATION_ALREADY_USED", "Invitation token has already been used.") from None
            if "invitation_not_found:" in lowered or "org_not_found:" in lowered:
                raise AppError(404, "INVITATION_NOT_FOUND", "Invitation was not found.") from None
            if "email_required:" in lowered:
                raise AppError(403, "EMAIL_REQUIRED", "A verified email address is required to accept an invitation.") from None
            log_audit_event(
                "database.error",
                operation="accept_organization_invitation",
                error_type=type(exc).__name__,
                error_code=err_code or None,
                error_message=err_msg,
            )
            raise AppError(503, "DATABASE_ERROR", "Failed to accept organization invitation.") from None

    def list_organization_members(
        self,
        *,
        actor_user_id: UUID,
        organization_id: UUID,
        include_email: bool = False,
    ) -> tuple[str | None, list[OrganizationMemberItem]]:
        self._require_org_member(actor_user_id, organization_id)
        client = self._get_client()
        org_str = str(organization_id)
        org_name: str | None = None
        try:
            org_res = (
                client.table("organizations")
                .select("id, name")
                .eq("id", org_str)
                .limit(1)
                .execute()
            )
            if org_res.data:
                raw_name = org_res.data[0].get("name")
                if isinstance(raw_name, str) and raw_name.strip():
                    org_name = raw_name.strip()

            try:
                res = (
                    client.table("organization_members")
                    .select("user_id, role, created_at, profiles(email, full_name, avatar_url)")
                    .eq("organization_id", org_str)
                    .execute()
                )
                rows = list(res.data or [])
            except Exception as embed_exc:
                embed_text = str(embed_exc).lower()
                if not any(m in embed_text for m in ("pgrst200", "42703", "relationship", "profiles")):
                    raise
                fallback_res = (
                    client.table("organization_members")
                    .select("user_id, role, created_at")
                    .eq("organization_id", org_str)
                    .execute()
                )
                rows = list(fallback_res.data or [])

            role_rank = {
                OrgRole.OWNER.value: 3,
                OrgRole.ADMIN.value: 2,
                OrgRole.MEMBER.value: 1,
            }
            items: list[OrganizationMemberItem] = []
            for row in rows:
                prof = row.get("profiles")
                if isinstance(prof, list):
                    prof = prof[0] if prof else None
                prof_dict = prof if isinstance(prof, dict) else {}
                raw_role = str(row.get("role", OrgRole.MEMBER.value))
                try:
                    validated_role = OrgRole(raw_role).value
                except ValueError:
                    continue
                items.append(
                    OrganizationMemberItem(
                        user_id=UUID(str(row["user_id"])),
                        full_name=prof_dict.get("full_name"),
                        email=prof_dict.get("email") if include_email else None,
                        avatar_url=prof_dict.get("avatar_url"),
                        role=validated_role,
                        joined_at=row["created_at"],
                    )
                )
            items.sort(key=lambda item: (-role_rank.get(str(item.role), 0), str(item.user_id)))
            return org_name, items
        except AppError:
            raise
        except Exception as exc:
            err_code, err_msg = self._extract_pg_error_info(exc)
            log_audit_event(
                "database.error",
                operation="list_organization_members",
                error_type=type(exc).__name__,
                error_code=err_code or None,
                error_message=err_msg,
            )
            raise AppError(503, "DATABASE_ERROR", "Failed to load organization members.") from None

    def update_org_member_role(
        self,
        *,
        actor_user_id: UUID,
        organization_id: UUID,
        target_user_id: UUID,
        new_role: str,
    ) -> dict[str, Any]:
        try:
            res = (
                self._get_client()
                .rpc(
                    "update_org_member_role_atomic",
                    {
                        "p_actor_user_id": str(actor_user_id),
                        "p_organization_id": str(organization_id),
                        "p_target_user_id": str(target_user_id),
                        "p_new_role": new_role.strip().lower(),
                    },
                )
                .execute()
            )
            data = res.data
            if isinstance(data, list):
                data = data[0] if data else None
            if not isinstance(data, dict) or "user_id" not in data:
                raise AppError(503, "DATABASE_ERROR", "Role update returned an invalid payload.")
            return {
                "organization_id": UUID(str(data["organization_id"])),
                "user_id": UUID(str(data["user_id"])),
                "role": str(data["role"]),
                "joined_at": str(data.get("created_at", "")),
            }
        except AppError:
            raise
        except Exception as exc:
            err_code, err_msg = self._extract_pg_error_info(exc)
            lowered = err_msg.lower()
            if err_code == "PGRST202" or "could not find the function" in lowered:
                self._raise_missing_org_invites_migration()
            if "last_owner_protected:" in lowered:
                raise AppError(409, "LAST_OWNER_PROTECTED", "The organization owner cannot be demoted.") from None
            if "forbidden:" in lowered:
                raise AppError(403, "FORBIDDEN", "Only the organization owner may update member roles.") from None
            if "member_not_found:" in lowered or "org_not_found:" in lowered:
                raise AppError(404, "MEMBER_NOT_FOUND", "Target user is not a member of this organization.") from None
            if "invalid_role:" in lowered or "invalid_target:" in lowered:
                raise AppError(422, "VALIDATION_ERROR", "Invalid role or target user.") from None
            log_audit_event(
                "database.error",
                operation="update_org_member_role",
                error_type=type(exc).__name__,
                error_code=err_code or None,
                error_message=err_msg,
            )
            raise AppError(503, "DATABASE_ERROR", "Failed to update organization member role.") from None

    def remove_org_member(
        self,
        *,
        actor_user_id: UUID,
        organization_id: UUID,
        target_user_id: UUID,
    ) -> dict[str, Any]:
        try:
            res = (
                self._get_client()
                .rpc(
                    "remove_org_member_atomic",
                    {
                        "p_actor_user_id": str(actor_user_id),
                        "p_organization_id": str(organization_id),
                        "p_target_user_id": str(target_user_id),
                    },
                )
                .execute()
            )
            data = res.data
            if isinstance(data, list):
                data = data[0] if data else None
            if not isinstance(data, dict) or "user_id" not in data:
                raise AppError(503, "DATABASE_ERROR", "Member removal returned an invalid payload.")
            return {
                "organization_id": UUID(str(data["organization_id"])),
                "user_id": UUID(str(data["user_id"])),
                "removed_role": str(data.get("removed_role", OrgRole.MEMBER.value)),
                "removed": bool(data.get("removed", True)),
            }
        except AppError:
            raise
        except Exception as exc:
            err_code, err_msg = self._extract_pg_error_info(exc)
            lowered = err_msg.lower()
            if err_code == "PGRST202" or "could not find the function" in lowered:
                self._raise_missing_org_invites_migration()
            if "last_owner_protected:" in lowered:
                raise AppError(409, "LAST_OWNER_PROTECTED", "The organization owner cannot be removed.") from None
            if "forbidden:" in lowered:
                raise AppError(403, "FORBIDDEN", "You do not have permission to remove this member.") from None
            if "member_not_found:" in lowered or "org_not_found:" in lowered:
                raise AppError(404, "MEMBER_NOT_FOUND", "Target user is not a member of this organization.") from None
            log_audit_event(
                "database.error",
                operation="remove_org_member",
                error_type=type(exc).__name__,
                error_code=err_code or None,
                error_message=err_msg,
            )
            raise AppError(503, "DATABASE_ERROR", "Failed to remove organization member.") from None

    def create_personal_workspace(
        self,
        *,
        user_id: UUID,
        user_email: str,
        workspace_name: str | None = None,
    ) -> dict[str, Any]:
        try:
            res = (
                self._get_client()
                .rpc(
                    "provision_personal_workspace_atomic",
                    {
                        "p_user_id": str(user_id),
                        "p_user_email": user_email.strip().lower(),
                        "p_workspace_name": workspace_name.strip() if workspace_name else None,
                    },
                )
                .execute()
            )
            data = res.data
            if isinstance(data, list):
                data = data[0] if data else None
            if not isinstance(data, dict) or "organization_id" not in data:
                raise AppError(503, "DATABASE_ERROR", "Personal workspace provisioning returned an invalid payload.")
            return {
                "organization_id": UUID(str(data["organization_id"])),
                "name": data.get("name"),
                "role": str(data.get("role", OrgRole.OWNER.value)),
                "is_demo": bool(data.get("is_demo", False)),
                "hindsight_bank_id": str(data["hindsight_bank_id"]),
            }
        except AppError:
            raise
        except Exception as exc:
            err_code, err_msg = self._extract_pg_error_info(exc)
            lowered = err_msg.lower()
            if err_code == "PGRST202" or "could not find the function" in lowered:
                self._raise_missing_org_invites_migration()
            if "already_has_organization:" in lowered:
                raise AppError(
                    409,
                    "ALREADY_HAS_ORGANIZATION",
                    "Your account already belongs to an organization.",
                ) from None
            if "email_required:" in lowered:
                raise AppError(403, "EMAIL_REQUIRED", "A verified email address is required.") from None
            log_audit_event(
                "database.error",
                operation="create_personal_workspace",
                error_type=type(exc).__name__,
                error_code=err_code or None,
                error_message=err_msg,
            )
            raise AppError(503, "DATABASE_ERROR", "Failed to create personal workspace.") from None
