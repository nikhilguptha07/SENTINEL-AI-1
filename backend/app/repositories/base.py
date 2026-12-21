"""Abstract repository protocol matching Suvarna Raju's Supabase schema."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Protocol
from uuid import UUID

from backend.app.schemas.analysis import AnalysisResponse
from backend.app.schemas.feedback import (
    FeedbackCreateRequest,
    FeedbackRecordItem,
    FeedbackRetentionJob,
)
from backend.app.schemas.incidents import IncidentCreateRequest, IncidentListItem, IncidentResponse
from backend.app.schemas.memories import MemoryReferenceItem, MetricsResponse
from backend.app.schemas.organizations import OrganizationInvitationItem, OrganizationMemberItem


class IncidentRepository(Protocol):
    """Typed persistence contract requiring verified user identity and org scope."""

    def is_org_member(self, user_id: UUID, organization_id: UUID) -> bool:
        """Return True if ``user_id`` belongs to ``organization_id``."""

    def get_org_member_role(self, user_id: UUID, organization_id: UUID) -> str | None:
        """Return the validated server-side role (owner, admin, member) or None."""

    def get_user_organization_ids(self, user_id: UUID) -> list[UUID]:
        """Return all organization IDs the user belongs to."""

    def get_user_organizations(self, user_id: UUID) -> list[dict[str, Any]]:
        """Return deterministically ranked verified organization memberships for ``user_id``."""

    def create_incident(self, user_id: UUID, payload: IncidentCreateRequest) -> IncidentResponse:
        """Persist a newly reported incident after verifying organization membership."""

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
        """Atomically create or replay an incident scoped to ``(organization_id, idempotency_key)``.

        Returns ``(incident, replayed)``. Raises ``AppError(409, "IDEMPOTENCY_CONFLICT", ...)``
        when reusing an unexpired key with a different ``request_fingerprint``.
        """

    def get_incident(
        self,
        incident_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID | None = None,
    ) -> IncidentResponse | None:
        """Fetch an incident scoped to the verified user's authorized organization(s)."""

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
        """Return paginated incidents filtered by accessible organizations and query filters."""

    def update_incident_after_analysis(
        self,
        incident_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID,
        classified_severity: str,
        new_status: str | None = None,
    ) -> IncidentResponse | None:
        """Update incident severity and status following analysis."""

    def update_incident_status(
        self,
        incident_id: UUID,
        status: str,
        *,
        user_id: UUID,
        organization_id: UUID,
    ) -> IncidentResponse | None:
        """Update incident lifecycle status."""

    def save_analysis(
        self,
        organization_id: UUID,
        analysis: AnalysisResponse,
        *,
        user_id: UUID,
    ) -> AnalysisResponse:
        """Persist an incident analysis result."""

    def get_latest_analysis(
        self,
        incident_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID | None = None,
    ) -> AnalysisResponse | None:
        """Return the most recent non-failed analysis for an incident, if any."""

    def get_analysis(
        self,
        analysis_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID | None = None,
    ) -> AnalysisResponse | None:
        """Return a specific analysis record by ID."""

    def save_feedback(
        self,
        *,
        organization_id: UUID,
        incident_id: UUID,
        user_id: UUID,
        payload: FeedbackCreateRequest,
        retained_in_memory: bool,
    ) -> FeedbackRecordItem:
        """Persist engineer verification feedback."""

    def mark_feedback_memory_retained(
        self,
        feedback_id: UUID,
        *,
        organization_id: UUID,
        user_id: UUID,
    ) -> FeedbackRecordItem | None:
        """Mark an existing feedback record as successfully retained in Hindsight."""

    def list_feedback_for_incident(
        self,
        incident_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID | None = None,
    ) -> list[FeedbackRecordItem]:
        """Return chronological feedback history for an incident."""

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
        """Persist an audit trail entry for a Hindsight operation."""

    def list_memory_references(
        self,
        incident_id: UUID,
        *,
        user_id: UUID,
        organization_id: UUID | None = None,
    ) -> list[MemoryReferenceItem]:
        """Return stored memory references for an incident."""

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
        """Atomically create or claim a retention job with lease and fencing token."""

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
        """Complete a claimed retention job if and only if the fencing token and lease are valid."""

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
        """Atomically verify active lease, upsert memory_reference, mark feedback retained, and complete job.

        Returns ``(completed_job, memory_reference_id)``. Raises ``AppError(409, "STALE_WORKER_CLAIM", ...)``
        if the lease expired or claim token no longer matches without mutating ``memory_references``
        or ``incident_feedback``. Raises ``AppError(409, "DATABASE_RECONCILIATION_FAILED", ...)`` if
        ``incident_feedback`` update affects zero rows.
        """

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
        """Transition a claimed retention job to retry_pending when still holding an unexpired claim."""

    def get_feedback_retention_job(
        self,
        *,
        organization_id: UUID,
        feedback_id: UUID,
        user_id: UUID,
    ) -> FeedbackRetentionJob | None:
        """Fetch retention job status for a feedback record."""

    def get_metrics(
        self,
        organization_id: UUID,
        *,
        user_id: UUID,
    ) -> MetricsResponse:
        """Compute organization-scoped operational metrics strictly from stored records."""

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
        """Create a pending single-use organization invitation storing only ``token_hash``."""

    def list_organization_invitations(
        self,
        *,
        actor_user_id: UUID,
        organization_id: UUID,
        now: datetime | None = None,
    ) -> list[OrganizationInvitationItem]:
        """List active pending invitations for an organization (owner/admin only)."""

    def revoke_organization_invitation(
        self,
        *,
        actor_user_id: UUID,
        organization_id: UUID,
        invitation_id: UUID,
        now: datetime | None = None,
    ) -> OrganizationInvitationItem:
        """Revoke an active pending invitation belonging to ``organization_id``."""

    def accept_organization_invitation(
        self,
        *,
        token_hash: str,
        user_id: UUID,
        user_email: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Atomically and idempotently accept an invitation without creating a new org."""

    def list_organization_members(
        self,
        *,
        actor_user_id: UUID,
        organization_id: UUID,
        include_email: bool = False,
    ) -> tuple[str | None, list[OrganizationMemberItem]]:
        """List organization members (exposing email only when ``include_email`` is True)."""

    def update_org_member_role(
        self,
        *,
        actor_user_id: UUID,
        organization_id: UUID,
        target_user_id: UUID,
        new_role: str,
    ) -> dict[str, Any]:
        """Update a non-owner member role between ``member`` and ``admin`` (owner only)."""

    def remove_org_member(
        self,
        *,
        actor_user_id: UUID,
        organization_id: UUID,
        target_user_id: UUID,
    ) -> dict[str, Any]:
        """Remove a non-owner member enforcing actor hierarchy and last-owner protection."""

    def create_personal_workspace(
        self,
        *,
        user_id: UUID,
        user_email: str,
        workspace_name: str | None = None,
    ) -> dict[str, Any]:
        """Create a personal workspace ONLY if ``user_id`` has zero existing memberships."""
