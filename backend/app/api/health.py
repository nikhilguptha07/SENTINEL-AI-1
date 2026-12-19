"""Health endpoint for readiness and scaffold verification."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends

from backend.app.core.config import Settings, get_settings
from backend.app.schemas.health import HealthChecks, HealthResponse

router = APIRouter(tags=["health"])


def _can_import_memory() -> bool:
    """Verify the shared Hindsight memory package is importable."""
    try:
        import memory  # noqa: F401
    except ImportError:
        return False
    return True


@router.get("/health", response_model=HealthResponse)
def health_check(settings: Settings = Depends(get_settings)) -> HealthResponse:
    """Return application liveness and safe non-secret configuration readiness."""
    mem_importable = _can_import_memory()
    prod_issues = settings.production_config_issues()
    status = "ok" if (mem_importable and not prod_issues) else "degraded"
    return HealthResponse(
        status=status,
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        timestamp=datetime.now(timezone.utc),
        checks=HealthChecks(
            memory_module_importable=mem_importable,
            groq_configured=settings.groq_configured,
            hindsight_configured=settings.hindsight_configured,
            supabase_configured=settings.supabase_configured,
        ),
    )
