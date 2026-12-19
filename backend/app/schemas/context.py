"""Authenticated user and organization membership context schemas."""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from pydantic import Field

from backend.app.schemas.common import ContractModel, OrgRole


class OrganizationMembershipItem(ContractModel):
    """Server-verified organization membership for the authenticated caller."""

    organization_id: UUID
    name: str | None = None
    role: OrgRole
    is_demo: bool = False
    hindsight_bank_id: str


class AuthContextResponse(ContractModel):
    """Response for ``GET /api/v1/me`` — authoritative tenant context resolution."""

    user_id: UUID
    email: str | None = None
    membership_status: Literal["resolved", "missing_membership"]
    active_organization_id: UUID | None = None
    active_organization_name: str | None = None
    role: OrgRole | None = None
    hindsight_bank_id: str | None = None
    organizations: list[OrganizationMembershipItem] = Field(default_factory=list)
    message: str | None = None
