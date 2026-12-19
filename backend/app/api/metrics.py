"""Organization-scoped operational metrics endpoint."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query

from backend.app.api.deps import get_repository, require_org_membership
from backend.app.core.errors import AppError
from backend.app.core.security import AuthenticatedUser, get_current_user
from backend.app.repositories.base import IncidentRepository
from backend.app.schemas.memories import MetricsResponse

router = APIRouter(tags=["metrics"])


@router.get("/metrics", response_model=MetricsResponse)
def get_metrics(
    organization_id: UUID | None = Query(default=None),
    user: AuthenticatedUser = Depends(get_current_user),
    repository: IncidentRepository = Depends(get_repository),
) -> MetricsResponse:
    """Return organization-scoped counts computed strictly from persisted DB records."""
    target_org_id = organization_id
    if target_org_id is not None:
        require_org_membership(repository, user, target_org_id)
    else:
        memberships = repository.get_user_organizations(user.user_id)
        if not memberships:
            raise AppError(
                status_code=403,
                code="FORBIDDEN",
                message="Caller does not belong to any organization.",
            )
        target_org_id = memberships[0]["organization_id"]
    return repository.get_metrics(target_org_id, user_id=user.user_id)
