"""Organization invitation and team management schemas."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import Field, field_validator

from backend.app.schemas.common import ContractModel, OrgRole

InviteableRole = Literal["admin", "member"]
InvitationStatus = Literal["pending", "accepted", "revoked", "expired"]

_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")


def _normalize_email(value: str) -> str:
    cleaned = value.strip().lower()
    if not cleaned or len(cleaned) < 3 or len(cleaned) > 254 or not _EMAIL_RE.fullmatch(cleaned):
        raise ValueError("A valid email address is required.")
    return cleaned


class CreateInvitationRequest(ContractModel):
    """Request body for ``POST /api/v1/organizations/{organization_id}/invitations``."""

    email: str = Field(min_length=3, max_length=254)
    role: InviteableRole = "member"
    expires_in_hours: int = Field(default=72, ge=1, le=336)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return _normalize_email(value)


class OrganizationInvitationItem(ContractModel):
    """Public invitation metadata (never exposes ``token_hash`` or plaintext tokens)."""

    invitation_id: UUID
    organization_id: UUID
    email: str
    role: InviteableRole
    status: InvitationStatus
    invited_by: UUID | None = None
    accepted_by: UUID | None = None
    accepted_at: datetime | None = None
    revoked_by: UUID | None = None
    revoked_at: datetime | None = None
    expires_at: datetime
    created_at: datetime


class CreateInvitationResponse(ContractModel):
    """Response for invitation creation; returns the plaintext token ONCE only."""

    invitation: OrganizationInvitationItem
    invite_token: str
    invite_path: str
    email_delivery_configured: bool = False
    notice: str = (
        "Email delivery is not configured in this environment. "
        "Share the one-time invite link securely with the intended recipient."
    )


class OrganizationInvitationsResponse(ContractModel):
    """List of pending invitations for an organization."""

    organization_id: UUID
    items: list[OrganizationInvitationItem] = Field(default_factory=list)
    total: int


class AcceptInvitationRequest(ContractModel):
    """Request body for ``POST /api/v1/invitations/accept``."""

    token: str = Field(min_length=20, max_length=256)

    @field_validator("token")
    @classmethod
    def validate_token(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 20 or len(cleaned) > 256 or any(ch.isspace() for ch in cleaned):
            raise ValueError("Invitation token format is invalid.")
        return cleaned


class AcceptInvitationResponse(ContractModel):
    """Result of accepting an organization invitation."""

    invitation_id: UUID
    organization_id: UUID
    organization_name: str | None = None
    role: OrgRole
    status: Literal["accepted"] = "accepted"
    replayed: bool = False
    already_member: bool = False
    hindsight_bank_id: str


class OrganizationMemberItem(ContractModel):
    """Member entry in an organization roster."""

    user_id: UUID
    full_name: str | None = None
    email: str | None = None
    avatar_url: str | None = None
    role: OrgRole
    joined_at: datetime


class OrganizationMembersResponse(ContractModel):
    """Team roster for a single organization."""

    organization_id: UUID
    organization_name: str | None = None
    hindsight_bank_id: str
    items: list[OrganizationMemberItem] = Field(default_factory=list)
    total: int


class UpdateMemberRoleRequest(ContractModel):
    """Request body for ``PATCH /api/v1/organizations/{organization_id}/members/{member_user_id}/role``."""

    role: InviteableRole


class UpdateMemberRoleResponse(ContractModel):
    """Typed response for ``PATCH /api/v1/organizations/{organization_id}/members/{member_user_id}/role``."""

    organization_id: UUID
    user_id: UUID
    role: InviteableRole
    joined_at: datetime


class CreatePersonalWorkspaceRequest(ContractModel):
    """Optional workspace name when a stranded zero-org user provisions their own workspace."""

    name: str | None = Field(default=None, min_length=2, max_length=120)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if len(cleaned) < 2:
            raise ValueError("Workspace name must be at least 2 characters.")
        return cleaned


class RemoveMemberResponse(ContractModel):
    """Confirmation payload after removing a member from an organization."""

    organization_id: UUID
    user_id: UUID
    removed_role: OrgRole
    removed: bool = True
