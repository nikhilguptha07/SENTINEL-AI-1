"""Organization-scoped WebSocket connection manager and event publisher.

Architecture note:
    This manager maintains in-memory per-organization subscriber sets for
    single-instance FastAPI/Uvicorn deployments (no database migration needed).
    If the backend is scaled horizontally across multiple workers or replicas,
    pair `publish_incident_event` with a shared pub/sub broker (e.g., Redis or
    Supabase Realtime broadcast) to fan events out across processes.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import UUID, uuid4

from fastapi import WebSocket

from backend.app.core.logging import log_audit_event
from backend.app.core.sanitization import redact_for_external
from backend.app.schemas.analysis import AnalysisResponse
from backend.app.schemas.incidents import IncidentResponse

WS_SUBPROTOCOL = "sentinel.v1"
WS_AUTH_PREFIX = "bearer."
_SEND_TIMEOUT_SECONDS = 5.0

IncidentEventType = Literal["incident.created", "incident.updated", "analysis.completed"]


def _enum_val(value: Any) -> Any:
    return getattr(value, "value", value)


def _iso_utc(value: Any) -> str:
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, str) and value.strip():
        return value
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def build_incident_event_payload(incident: IncidentResponse) -> dict[str, Any]:
    """Build a strictly allowlisted, redacted summary payload for incident WebSocket events.

    Excludes ``description``, ``error_logs``, ``metadata``, ``created_by``, secrets, and PII.
    Clients fetch full role-scoped details over authenticated REST when needed.
    """
    severity = _enum_val(incident.classified_severity or incident.reported_severity or "medium")
    return {
        "incident_id": str(incident.incident_id),
        "title": redact_for_external(incident.title)[:200],
        "service_name": redact_for_external(incident.service_name)[:100],
        "environment": str(_enum_val(incident.environment)),
        "severity": str(severity),
        "status": str(_enum_val(incident.status)),
        "created_at": _iso_utc(incident.created_at),
        "updated_at": _iso_utc(incident.updated_at),
    }


def build_analysis_event_payload(
    analysis: AnalysisResponse,
    *,
    incident_status: str | None = None,
) -> dict[str, Any]:
    """Build a strictly allowlisted, redacted summary payload for ``analysis.completed`` events."""
    payload: dict[str, Any] = {
        "incident_id": str(analysis.incident_id),
        "analysis_id": str(analysis.analysis_id),
        "severity": str(_enum_val(analysis.severity)),
        "analysis_status": str(_enum_val(analysis.analysis_status)),
        "memory_enabled": bool(analysis.memory_enabled),
        "model_used": redact_for_external(analysis.model_used) if analysis.model_used else None,
        "recalled_memory_count": len(analysis.recalled_memories),
        "created_at": _iso_utc(analysis.created_at),
    }
    if incident_status is not None:
        payload["status"] = str(incident_status)
    return payload


@dataclass(eq=False)
class WsClientConnection:
    """Tracks one authenticated WebSocket client bound strictly to one organization."""

    websocket: WebSocket
    organization_id: UUID
    user_id: UUID
    loop: asyncio.AbstractEventLoop
    last_seen: float = field(default_factory=time.monotonic)
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class IncidentWebSocketManager:
    """Thread-safe, organization-isolated WebSocket hub with bounded connections."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._connections: dict[UUID, set[WsClientConnection]] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        """Record the active server event loop for thread-safe sync event publication."""
        self._loop = loop

    def clear_loop(self) -> None:
        self._loop = None

    async def register(
        self,
        *,
        organization_id: UUID,
        user_id: UUID,
        websocket: WebSocket,
        max_per_org: int = 50,
        max_total: int = 500,
    ) -> WsClientConnection | None:
        """Register an authenticated WebSocket under ``organization_id`` if within caps."""
        loop = asyncio.get_running_loop()
        self._loop = loop
        conn = WsClientConnection(
            websocket=websocket,
            organization_id=organization_id,
            user_id=user_id,
            loop=loop,
        )
        async with self._lock:
            total = sum(len(group) for group in self._connections.values())
            org_group = self._connections.get(organization_id, set())
            if total >= max_total or len(org_group) >= max_per_org:
                return None
            self._connections.setdefault(organization_id, set()).add(conn)
        return conn

    async def unregister(self, conn: WsClientConnection) -> None:
        """Remove a client connection cleanly and prune empty organization buckets."""
        async with self._lock:
            group = self._connections.get(conn.organization_id)
            if group is None:
                return
            group.discard(conn)
            if not group:
                self._connections.pop(conn.organization_id, None)

    async def connection_count(self, organization_id: UUID | None = None) -> int:
        async with self._lock:
            if organization_id is not None:
                return len(self._connections.get(organization_id, set()))
            return sum(len(group) for group in self._connections.values())

    async def send_json(self, conn: WsClientConnection, message: dict[str, Any]) -> bool:
        """Send one JSON frame with lock + timeout; return False if socket failed."""
        try:
            async with conn.send_lock:
                await asyncio.wait_for(
                    conn.websocket.send_json(message),
                    timeout=_SEND_TIMEOUT_SECONDS,
                )
            return True
        except Exception:
            await self.unregister(conn)
            return False

    async def broadcast_org_event(
        self,
        organization_id: UUID,
        envelope: dict[str, Any],
    ) -> int:
        """Deliver an event strictly to active subscribers of ``organization_id``."""
        async with self._lock:
            targets = list(self._connections.get(organization_id, set()))
        if not targets:
            return 0
        results = await asyncio.gather(
            *(self.send_json(conn, envelope) for conn in targets),
            return_exceptions=True,
        )
        return sum(1 for item in results if item is True)

    def publish_incident_event(
        self,
        event_type: IncidentEventType,
        *,
        organization_id: UUID,
        incident_id: UUID,
        payload: dict[str, Any],
    ) -> None:
        """Schedule an org-scoped event broadcast safely from sync or async route handlers.

        Never raises and never blocks or rolls back successful HTTP database mutations.
        """
        envelope: dict[str, Any] = {
            "type": event_type,
            "event_id": str(uuid4()),
            "organization_id": str(organization_id),
            "incident_id": str(incident_id),
            "timestamp": _iso_utc(None),
            "payload": payload,
        }

        target_loop: asyncio.AbstractEventLoop | None = None
        # Prefer loops belonging to active clients in this organization (handles TestClient portals).
        org_clients = self._connections.get(organization_id)
        if org_clients:
            sample = next(iter(org_clients), None)
            if sample is not None and not sample.loop.is_closed():
                target_loop = sample.loop
        if target_loop is None and self._loop is not None and not self._loop.is_closed():
            target_loop = self._loop

        if target_loop is None:
            return

        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        try:
            if running_loop is target_loop:
                target_loop.create_task(self.broadcast_org_event(organization_id, envelope))
            else:
                future = asyncio.run_coroutine_threadsafe(
                    self.broadcast_org_event(organization_id, envelope),
                    target_loop,
                )
                future.add_done_callback(_consume_future_error)
        except Exception as exc:
            log_audit_event(
                "ws.publish_failed",
                event_type=event_type,
                organization_id=organization_id,
                error_type=type(exc).__name__,
            )

    async def close_all(self, *, code: int = 1001, reason: str = "Server shutting down") -> None:
        """Gracefully close all active WebSocket connections during server shutdown."""
        async with self._lock:
            all_conns = [conn for group in self._connections.values() for conn in group]
            self._connections.clear()
        for conn in all_conns:
            try:
                async with conn.send_lock:
                    await asyncio.wait_for(conn.websocket.close(code=code, reason=reason), timeout=2.0)
            except Exception:
                continue


def _consume_future_error(future: Any) -> None:
    try:
        future.exception()
    except Exception:
        return


ws_manager = IncidentWebSocketManager()


def get_ws_manager() -> IncidentWebSocketManager:
    """FastAPI dependency returning the process-wide WebSocket connection manager."""
    return ws_manager
