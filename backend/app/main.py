"""FastAPI entrypoint for SENTINEL AI backend."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

# Support running directly inside backend/ (e.g., `uvicorn app.main:app`) as well as repo root.
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from fastapi import FastAPI, Request  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint  # noqa: E402
from starlette.responses import Response  # noqa: E402

from backend.app.api.health import router as health_router  # noqa: E402
from backend.app.api.router import api_v1_router  # noqa: E402
from backend.app.core.config import get_settings  # noqa: E402
from backend.app.core.errors import RequestIDMiddleware, register_exception_handlers  # noqa: E402
from backend.app.services.ws_manager import get_ws_manager  # noqa: E402


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    manager = get_ws_manager()
    manager.bind_loop(asyncio.get_running_loop())
    try:
        yield
    finally:
        await manager.close_all()
        manager.clear_loop()


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach safe baseline HTTP security headers to all backend responses."""

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = get_settings()
    if settings.is_production_like:
        fatal_issues = settings.fatal_production_config_issues()
        if fatal_issues:
            raise RuntimeError(
                "Refusing to start in staging/production with unsafe configuration: "
                + "; ".join(fatal_issues)
            )
    is_prod = settings.is_production_like
    app = FastAPI(
        title="SENTINEL AI API",
        version=settings.app_version,
        description="Memory-Powered Intelligent Incident Response Agent API",
        docs_url=None if is_prod else "/docs",
        redoc_url=None if is_prod else "/redoc",
        openapi_url=None if is_prod else "/openapi.json",
        lifespan=_lifespan,
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestIDMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID", "Idempotency-Key", "Accept"],
        expose_headers=["X-Request-ID", "X-Idempotency-Replayed"],
    )
    register_exception_handlers(app)
    app.include_router(health_router)
    app.include_router(api_v1_router)
    return app


app = create_app()
