"""Memory evidence, demo comparison, and metrics schemas matching docs/API_CONTRACT.md."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import Field

from backend.app.schemas.analysis import AnalysisResponse, RecalledMemoryItem
from backend.app.schemas.common import ContractModel, MemoryOperation


class MemoryReferenceItem(ContractModel):
    """Stored audit entry for a Hindsight memory operation."""

    memory_reference_id: UUID
    feedback_id: UUID | None = Field(default=None, exclude=True)
    operation: MemoryOperation
    hindsight_document_id: str | None = None
    verified: bool
    summary: str | None = None
    created_at: datetime
    incident_id: UUID | None = None
    service_name: str | None = None
    confirmed_root_cause: str | None = None
    successful_fix: str | None = None
    failed_fixes: list[str] = Field(default_factory=list)


class IncidentMemoriesResponse(ContractModel):
    """Response payload for ``GET /api/v1/incidents/{incident_id}/memories``."""

    incident_id: UUID
    bank_id: str
    items: list[MemoryReferenceItem] = Field(default_factory=list)
    live_recall: list[RecalledMemoryItem] | None = None
    live_reflect: str | None = None
    live_recall_status: str | None = None
    live_reflect_status: str | None = None
    warnings: list[str] = Field(default_factory=list)


class DemoCompareRequest(ContractModel):
    """Request body for ``POST /api/v1/demo/compare``."""

    incident_id: UUID
    include_reflect: bool = True


class ObservableDifferences(ContractModel):
    """Measured, non-fabricated differences between memory OFF and memory ON runs."""

    recalled_memory_count: int = Field(ge=0)
    evidence_reference_count: int = Field(ge=0)
    had_reflection_insight: bool


class DemoCompareResponse(ContractModel):
    """Side-by-side comparison response for ``POST /api/v1/demo/compare``."""

    incident_id: UUID
    without_memory: AnalysisResponse
    with_memory: AnalysisResponse
    observable_differences: ObservableDifferences
    generated_at: datetime


class SeverityBreakdown(ContractModel):
    critical: int = Field(default=0, ge=0)
    high: int = Field(default=0, ge=0)
    medium: int = Field(default=0, ge=0)
    low: int = Field(default=0, ge=0)


class MetricsResponse(ContractModel):
    """Organization-scoped operational metrics response for ``GET /api/v1/metrics``."""

    organization_id: UUID
    total_incidents: int = Field(ge=0)
    resolved_incidents: int = Field(ge=0)
    verified_memories_retained: int = Field(ge=0)
    severity_breakdown: SeverityBreakdown
    helpful_feedback_count: int = Field(ge=0)
    total_feedback_count: int = Field(ge=0)
    generated_at: datetime


class OrganizationMemoryStatusResponse(ContractModel):
    """Read-only Hindsight bank existence status for a single authorized organization."""

    bank_id: str
    provider_key_configured: bool
    bank_exists: bool | None = None
    checked_at: datetime
