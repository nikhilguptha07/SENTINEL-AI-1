"""FastAPI dependency providers for repositories, memory adapters, Groq, and auth."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from functools import lru_cache
from uuid import UUID

from fastapi import Depends

from backend.app.core.config import Settings, get_settings
from backend.app.core.errors import AppError
from backend.app.core.security import AuthenticatedUser
from backend.app.repositories.base import IncidentRepository
from backend.app.repositories.memory_repo import InMemoryIncidentRepository
from backend.app.repositories.supabase_repo import SupabaseIncidentRepository
from backend.app.schemas.common import OrgRole
from backend.app.services.groq_service import GroqIncidentAnalyzer
from backend.app.services.incident_agent import IncidentAgentService
from backend.app.services.memory_adapter import (
    HindsightMemoryAdapter,
    MemoryAdapter,
    MockMemoryAdapter,
)


@lru_cache(maxsize=1)
def _get_shared_in_memory_repo() -> InMemoryIncidentRepository:
    return InMemoryIncidentRepository()


@lru_cache(maxsize=1)
def _get_shared_mock_memory_adapter() -> MockMemoryAdapter:
    return MockMemoryAdapter()


def get_repository(settings: Settings = Depends(get_settings)) -> IncidentRepository:
    """Resolve the active transactional repository (never falls back to memory in staging/production)."""
    if settings.is_production_like:
        if settings.storage_backend_mode == "memory" or not settings.supabase_configured:
            raise AppError(
                status_code=503,
                code="DATABASE_NOT_CONFIGURED",
                message="Supabase persistence must be configured in staging/production.",
            )
        return SupabaseIncidentRepository(settings=settings)
    if settings.storage_backend_mode == "supabase":
        return SupabaseIncidentRepository(settings=settings)
    if settings.storage_backend_mode == "memory":
        return _get_shared_in_memory_repo()
    if settings.supabase_configured:
        return SupabaseIncidentRepository(settings=settings)
    return _get_shared_in_memory_repo()


def get_memory_adapter(settings: Settings = Depends(get_settings)) -> Iterator[MemoryAdapter]:
    """Resolve the Hindsight memory adapter and close owned HTTP sessions after the request."""
    if settings.memory_adapter_mode == "mock":
        if settings.is_production_like:
            raise AppError(
                status_code=503,
                code="MEMORY_NOT_CONFIGURED",
                message="Mock memory adapter is disabled in staging/production.",
            )
        yield _get_shared_mock_memory_adapter()
        return
    adapter = HindsightMemoryAdapter(settings=settings)
    try:
        yield adapter
    finally:
        adapter.close()


def get_groq_analyzer(settings: Settings = Depends(get_settings)) -> GroqIncidentAnalyzer:
    """Provide the Groq structured analysis service."""
    return GroqIncidentAnalyzer(settings=settings)


def get_incident_agent(
    repository: IncidentRepository = Depends(get_repository),
    memory_adapter: MemoryAdapter = Depends(get_memory_adapter),
    groq_analyzer: GroqIncidentAnalyzer = Depends(get_groq_analyzer),
) -> IncidentAgentService:
    """Build the core SENTINEL AI incident agent service."""
    return IncidentAgentService(
        repository=repository,
        memory_adapter=memory_adapter,
        groq_analyzer=groq_analyzer,
    )


ALL_ORG_ROLES: tuple[OrgRole, ...] = (OrgRole.OWNER, OrgRole.ADMIN, OrgRole.MEMBER)


def require_org_role(
    repository: IncidentRepository,
    user: AuthenticatedUser,
    organization_id: UUID,
    *,
    allowed_roles: Iterable[OrgRole] = ALL_ORG_ROLES,
) -> str:
    """Verify organization membership and server-side role from ``organization_members``."""
    role = repository.get_org_member_role(user.user_id, organization_id)
    allowed_values = {r.value for r in allowed_roles}
    if role is None or role not in allowed_values:
        raise AppError(
            status_code=403,
            code="FORBIDDEN",
            message="You do not have permission to perform this action in this organization.",
        )
    return role


def require_org_membership(
    repository: IncidentRepository,
    user: AuthenticatedUser,
    organization_id: UUID,
) -> str:
    """Enforce tenant membership and return valid server-side role or raise ``403 Forbidden``."""
    return require_org_role(repository, user, organization_id, allowed_roles=ALL_ORG_ROLES)
