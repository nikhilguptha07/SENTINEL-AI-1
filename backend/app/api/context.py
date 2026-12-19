"""Authenticated user and organization membership context endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from backend.app.api.deps import get_repository
from backend.app.core.security import AuthenticatedUser, get_current_user
from backend.app.repositories.base import IncidentRepository
from backend.app.schemas.context import AuthContextResponse, OrganizationMembershipItem

router = APIRouter(tags=["context"])


@router.get("/me", response_model=AuthContextResponse)
def get_auth_context(
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
) -> AuthContextResponse:
    """Return server-verified organization memberships and Hindsight bank ID.

    Never assumes a default tenant and never auto-creates organizations or memberships.
    """
    memberships = [
        OrganizationMembershipItem(**item)
        for item in repository.get_user_organizations(user.user_id)
    ]
    if not memberships:
        return AuthContextResponse(
            user_id=user.user_id,
            email=user.email,
            membership_status="missing_membership",
            active_organization_id=None,
            active_organization_name=None,
            role=None,
            hindsight_bank_id=None,
            organizations=[],
            message=(
                "Your authenticated account does not belong to any organization yet. "
                "Ask an organization administrator to add your account to organization_members "
                "before submitting incidents or accessing Hindsight memory."
            ),
        )

    active = memberships[0]
    return AuthContextResponse(
        user_id=user.user_id,
        email=user.email,
        membership_status="resolved",
        active_organization_id=active.organization_id,
        active_organization_name=active.name,
        role=active.role,
        hindsight_bank_id=active.hindsight_bank_id,
        organizations=memberships,
        message=None,
    )
