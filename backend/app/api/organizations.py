"""Organization invitation and team management API routes."""

from __future__ import annotations

import hashlib
import secrets
from uuid import UUID

from fastapi import APIRouter, Depends, status

from backend.app.api.deps import (
    get_memory_adapter,
    get_repository,
    require_org_membership,
    require_org_role,
)
from backend.app.core.errors import AppError
from backend.app.core.logging import log_audit_event
from backend.app.core.security import AuthenticatedUser, get_current_user
from backend.app.repositories.base import IncidentRepository
from backend.app.schemas.common import OrgRole
from backend.app.schemas.context import OrganizationMembershipItem
from backend.app.schemas.memories import OrganizationMemoryStatusResponse
from backend.app.schemas.organizations import (
    AcceptInvitationRequest,
    AcceptInvitationResponse,
    CreateInvitationRequest,
    CreateInvitationResponse,
    CreatePersonalWorkspaceRequest,
    OrganizationInvitationItem,
    OrganizationInvitationsResponse,
    OrganizationMembersResponse,
    RemoveMemberResponse,
    UpdateMemberRoleRequest,
    UpdateMemberRoleResponse,
)
from backend.app.services.memory_adapter import MemoryAdapter
from memory import build_org_bank_id

router = APIRouter(tags=["organizations"])


def _hash_invitation_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@router.post(
    "/organizations/{organization_id}/invitations",
    response_model=CreateInvitationResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_invitation(
    organization_id: UUID,
    payload: CreateInvitationRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
) -> CreateInvitationResponse:
    """Create a cryptographically random, single-use invitation scoped to one organization."""
    actor_role = require_org_role(
        repository,
        user,
        organization_id,
        allowed_roles=(OrgRole.OWNER, OrgRole.ADMIN),
    )
    if actor_role == OrgRole.ADMIN.value and payload.role != OrgRole.MEMBER.value:
        raise AppError(
            status_code=403,
            code="FORBIDDEN",
            message="Organization admins may invite member roles only.",
        )

    raw_token = secrets.token_urlsafe(32)
    token_hash = _hash_invitation_token(raw_token)
    ttl_seconds = payload.expires_in_hours * 3600

    invitation = repository.create_organization_invitation(
        actor_user_id=user.user_id,
        organization_id=organization_id,
        email=payload.email,
        role=payload.role,
        token_hash=token_hash,
        ttl_seconds=ttl_seconds,
    )
    log_audit_event(
        "org.invitation_created",
        organization_id=organization_id,
        invitation_id=invitation.invitation_id,
        actor_user_id=user.user_id,
        invited_role=invitation.role,
    )
    return CreateInvitationResponse(
        invitation=invitation,
        invite_token=raw_token,
        invite_path=f"/invite/{raw_token}",
        email_delivery_configured=False,
    )


@router.get(
    "/organizations/{organization_id}/invitations",
    response_model=OrganizationInvitationsResponse,
)
def list_invitations(
    organization_id: UUID,
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
) -> OrganizationInvitationsResponse:
    """List active pending invitations for an organization (owner/admin only, never exposes hashes)."""
    require_org_role(
        repository,
        user,
        organization_id,
        allowed_roles=(OrgRole.OWNER, OrgRole.ADMIN),
    )
    items = repository.list_organization_invitations(
        actor_user_id=user.user_id,
        organization_id=organization_id,
    )
    return OrganizationInvitationsResponse(
        organization_id=organization_id,
        items=items,
        total=len(items),
    )


@router.delete(
    "/organizations/{organization_id}/invitations/{invitation_id}",
    response_model=OrganizationInvitationItem,
)
def revoke_invitation(
    organization_id: UUID,
    invitation_id: UUID,
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
) -> OrganizationInvitationItem:
    """Revoke a pending invitation belonging strictly to ``organization_id``."""
    require_org_role(
        repository,
        user,
        organization_id,
        allowed_roles=(OrgRole.OWNER, OrgRole.ADMIN),
    )
    revoked = repository.revoke_organization_invitation(
        actor_user_id=user.user_id,
        organization_id=organization_id,
        invitation_id=invitation_id,
    )
    log_audit_event(
        "org.invitation_revoked",
        organization_id=organization_id,
        invitation_id=revoked.invitation_id,
        actor_user_id=user.user_id,
    )
    return revoked


@router.post("/invitations/accept", response_model=AcceptInvitationResponse)
def accept_invitation(
    payload: AcceptInvitationRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
) -> AcceptInvitationResponse:
    """Atomically accept an organization invitation for the authenticated user without creating a new org."""
    if not user.email or not user.email.strip():
        raise AppError(
            status_code=403,
            code="EMAIL_REQUIRED",
            message="A verified email address is required to accept an organization invitation.",
        )
    if not user.email_verified:
        raise AppError(
            status_code=403,
            code="EMAIL_NOT_VERIFIED",
            message="Confirm your email address before accepting this organization invitation.",
        )

    token_hash = _hash_invitation_token(payload.token)
    result = repository.accept_organization_invitation(
        token_hash=token_hash,
        user_id=user.user_id,
        user_email=user.email.strip().lower(),
    )
    org_id = result["organization_id"]
    log_audit_event(
        "org.invitation_accepted",
        organization_id=org_id,
        invitation_id=result["invitation_id"],
        user_id=user.user_id,
        role=result["role"],
        replayed=bool(result.get("replayed", False)),
    )
    return AcceptInvitationResponse(
        invitation_id=result["invitation_id"],
        organization_id=org_id,
        organization_name=result.get("organization_name"),
        role=result["role"],
        status="accepted",
        replayed=bool(result.get("replayed", False)),
        already_member=bool(result.get("already_member", False)),
        hindsight_bank_id=build_org_bank_id(str(org_id)),
    )


@router.get(
    "/organizations/{organization_id}/members",
    response_model=OrganizationMembersResponse,
)
def list_organization_members(
    organization_id: UUID,
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
) -> OrganizationMembersResponse:
    """List members belonging to ``organization_id`` (emails exposed only to owner/admin)."""
    caller_role = require_org_membership(repository, user, organization_id)
    include_email = caller_role in (OrgRole.OWNER.value, OrgRole.ADMIN.value)
    org_name, members = repository.list_organization_members(
        actor_user_id=user.user_id,
        organization_id=organization_id,
        include_email=include_email,
    )
    return OrganizationMembersResponse(
        organization_id=organization_id,
        organization_name=org_name,
        hindsight_bank_id=build_org_bank_id(str(organization_id)),
        items=members,
        total=len(members),
    )


@router.post(
    "/organizations/personal",
    response_model=OrganizationMembershipItem,
    status_code=status.HTTP_201_CREATED,
)
def create_personal_workspace(
    payload: CreatePersonalWorkspaceRequest | None = None,
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
) -> OrganizationMembershipItem:
    """Provision a personal workspace ONLY for verified users with zero memberships.

    Provides a safe recovery path if an invited signup's invitation expired or was
    revoked before email confirmation. Never runs during invitation acceptance.
    """
    if not user.email or not user.email.strip():
        raise AppError(
            status_code=403,
            code="EMAIL_REQUIRED",
            message="A verified email address is required to create a workspace.",
        )
    if not user.email_verified:
        raise AppError(
            status_code=403,
            code="EMAIL_NOT_VERIFIED",
            message="Confirm your email address before creating a workspace.",
        )
    created = repository.create_personal_workspace(
        user_id=user.user_id,
        user_email=user.email.strip().lower(),
        workspace_name=payload.name if payload is not None else None,
    )
    log_audit_event(
        "org.personal_workspace_created",
        organization_id=created["organization_id"],
        user_id=user.user_id,
    )
    return OrganizationMembershipItem(**created)


@router.patch(
    "/organizations/{organization_id}/members/{member_user_id}/role",
    response_model=UpdateMemberRoleResponse,
)
def update_member_role(
    organization_id: UUID,
    member_user_id: UUID,
    payload: UpdateMemberRoleRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
) -> UpdateMemberRoleResponse:
    """Promote or demote a non-owner member between ``member`` and ``admin`` (owner only)."""
    require_org_role(
        repository,
        user,
        organization_id,
        allowed_roles=(OrgRole.OWNER,),
    )
    updated = repository.update_org_member_role(
        actor_user_id=user.user_id,
        organization_id=organization_id,
        target_user_id=member_user_id,
        new_role=payload.role,
    )
    log_audit_event(
        "org.member_role_updated",
        organization_id=organization_id,
        actor_user_id=user.user_id,
        target_user_id=member_user_id,
        new_role=updated["role"],
    )
    return UpdateMemberRoleResponse(
        organization_id=updated["organization_id"],
        user_id=updated["user_id"],
        role=updated["role"],
        joined_at=updated["joined_at"],
    )


@router.delete(
    "/organizations/{organization_id}/members/{member_user_id}",
    response_model=RemoveMemberResponse,
)
def remove_organization_member(
    organization_id: UUID,
    member_user_id: UUID,
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
) -> RemoveMemberResponse:
    """Remove a non-owner member (admin: ``member`` only; owner: ``admin`` or ``member``)."""
    require_org_role(
        repository,
        user,
        organization_id,
        allowed_roles=(OrgRole.OWNER, OrgRole.ADMIN),
    )
    removed = repository.remove_org_member(
        actor_user_id=user.user_id,
        organization_id=organization_id,
        target_user_id=member_user_id,
    )
    log_audit_event(
        "org.member_removed",
        organization_id=organization_id,
        actor_user_id=user.user_id,
        target_user_id=member_user_id,
        removed_role=removed["removed_role"],
    )
    return RemoveMemberResponse(
        organization_id=removed["organization_id"],
        user_id=removed["user_id"],
        removed_role=removed["removed_role"],
        removed=True,
    )


@router.get(
    "/organizations/{organization_id}/memory-status",
    response_model=OrganizationMemoryStatusResponse,
)
def get_organization_memory_status(
    organization_id: UUID,
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
    memory_adapter: MemoryAdapter = Depends(get_memory_adapter),
) -> OrganizationMemoryStatusResponse:
    """Return cached read-only Hindsight bank existence status for one organization.

    Strictly derives ``bank_id`` server-side from ``organization_id`` after verifying
    caller membership; ignores any client-supplied bank identifier and never returns
    other organizations' bank IDs or bank listings.
    """
    require_org_membership(repository, user, organization_id)
    status_result = memory_adapter.get_bank_status(str(organization_id))
    return OrganizationMemoryStatusResponse(
        bank_id=status_result.bank_id,
        provider_key_configured=status_result.provider_key_configured,
        bank_exists=status_result.bank_exists,
        checked_at=status_result.checked_at,
    )
