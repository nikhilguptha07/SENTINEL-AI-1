"""Top-level API v1 router registry."""

from fastapi import APIRouter

from backend.app.api.context import router as context_router
from backend.app.api.demo import router as demo_router
from backend.app.api.incidents import router as incidents_router
from backend.app.api.messages import router as messages_router
from backend.app.api.metrics import router as metrics_router
from backend.app.api.organizations import router as organizations_router
from backend.app.api.ws import router as ws_router

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(context_router)
api_v1_router.include_router(organizations_router)
api_v1_router.include_router(incidents_router)
api_v1_router.include_router(messages_router)
api_v1_router.include_router(demo_router)
api_v1_router.include_router(metrics_router)
api_v1_router.include_router(ws_router)
