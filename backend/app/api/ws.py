"""Authenticated, organization-scoped WebSocket endpoint for live incident updates."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect, status

from backend.app.api.deps import ALL_ORG_ROLES, get_repository
from backend.app.core.config import Settings, get_settings
from backend.app.core.errors import AppError
from backend.app.core.logging import log_audit_event
from backend.app.core.security import AuthVerifier, extract_bearer_token, get_auth_verifier
from backend.app.repositories.base import IncidentRepository
from backend.app.services.ws_manager import (
    WS_AUTH_PREFIX,
    WS_SUBPROTOCOL,
    IncidentWebSocketManager,
    get_ws_manager,
)

router = APIRouter(prefix="/ws", tags=["websocket"])

_MAX_INCOMING_MESSAGE_BYTES = 4096
_ALLOWED_ROLE_VALUES = {r.value for r in ALL_ORG_ROLES}


def _extract_ws_token(websocket: WebSocket) -> tuple[str | None, str | None, str | None]:
    """Extract JWT strictly from headers (never URL query strings).

    Returns ``(token, selected_subprotocol, error_reason)``.
    """
    # Reject query-string tokens so JWTs are never leaked in access logs or browser history.
    if any(k in websocket.query_params for k in ("token", "access_token", "jwt", "auth")):
        return None, None, "Authentication tokens are forbidden in query parameters."

    auth_header = websocket.headers.get("authorization")
    raw_protocols = websocket.headers.get("sec-websocket-protocol", "")
    protocols = [p.strip() for p in raw_protocols.split(",") if p.strip()]
    selected_subprotocol = WS_SUBPROTOCOL if WS_SUBPROTOCOL in protocols else None

    if auth_header:
        try:
            token = extract_bearer_token(auth_header)
        except AppError:
            return None, selected_subprotocol, "Invalid Authorization Bearer header."
        return token, selected_subprotocol, None

    for proto in protocols:
        if proto.startswith(WS_AUTH_PREFIX) and len(proto) > len(WS_AUTH_PREFIX):
            candidate = proto[len(WS_AUTH_PREFIX) :].strip()
            if candidate:
                return candidate, selected_subprotocol, None

    return None, selected_subprotocol, "Missing WebSocket authentication token."


def _is_origin_allowed(websocket: WebSocket, settings: Settings) -> bool:
    """Protect against Cross-Site WebSocket Hijacking (CSWSH) when an Origin header is present."""
    origin = websocket.headers.get("origin")
    if not origin:
        # Non-browser clients (CLI/tests) omit Origin; browser handshakes always send Origin.
        return True
    normalized = origin.strip().rstrip("/")
    allowed = {item.strip().rstrip("/") for item in settings.cors_origin_list}
    return normalized in allowed


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@router.websocket("/incidents")
async def websocket_incidents(
    websocket: WebSocket,
    organization_id: UUID | None = Query(default=None),
    settings: Settings = Depends(get_settings),
    verifier: AuthVerifier = Depends(get_auth_verifier),
    repository: IncidentRepository = Depends(get_repository),
    manager: IncidentWebSocketManager = Depends(get_ws_manager),
) -> None:
    """Stream real-time incident events strictly scoped to the caller's verified organization."""
    if not _is_origin_allowed(websocket, settings):
        log_audit_event("ws.rejected", reason="origin_not_allowed")
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Origin not allowed")
        return

    token, selected_subprotocol, token_error = _extract_ws_token(websocket)
    if token_error or not token:
        log_audit_event("ws.rejected", reason="missing_or_invalid_token")
        await websocket.close(
            code=status.WS_1008_POLICY_VIOLATION,
            reason=(token_error or "Unauthorized")[:120],
        )
        return

    # 1. Verify Supabase JWT strictly BEFORE calling accept().
    try:
        user = await asyncio.to_thread(verifier.verify_token, token)
    except AppError as exc:
        close_code = (
            status.WS_1013_TRY_AGAIN_LATER
            if exc.status_code >= 500
            else status.WS_1008_POLICY_VIOLATION
        )
        log_audit_event("ws.rejected", reason=exc.code)
        await websocket.close(code=close_code, reason=exc.code)
        return
    except Exception:
        log_audit_event("ws.rejected", reason="auth_error")
        await websocket.close(code=status.WS_1013_TRY_AGAIN_LATER, reason="AUTH_UNAVAILABLE")
        return

    # 2. Verify organization membership & tenant isolation strictly BEFORE calling accept().
    target_org_id: UUID
    try:
        if organization_id is not None:
            role = await asyncio.to_thread(
                repository.get_org_member_role,
                user.user_id,
                organization_id,
            )
            if role is None or role not in _ALLOWED_ROLE_VALUES:
                log_audit_event(
                    "ws.rejected",
                    reason="forbidden_org",
                    user_id=user.user_id,
                    organization_id=organization_id,
                )
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="FORBIDDEN")
                return
            target_org_id = organization_id
        else:
            memberships = await asyncio.to_thread(
                repository.get_user_organizations,
                user.user_id,
            )
            if not memberships:
                log_audit_event("ws.rejected", reason="missing_org_membership", user_id=user.user_id)
                await websocket.close(
                    code=status.WS_1008_POLICY_VIOLATION,
                    reason="MISSING_ORGANIZATION_MEMBERSHIP",
                )
                return
            target_org_id = memberships[0]["organization_id"]
    except AppError as exc:
        close_code = (
            status.WS_1013_TRY_AGAIN_LATER
            if exc.status_code >= 500
            else status.WS_1008_POLICY_VIOLATION
        )
        log_audit_event("ws.rejected", reason=exc.code, user_id=user.user_id)
        await websocket.close(code=close_code, reason=exc.code)
        return

    # 3. Register with bounded connection caps, then accept with safe subprotocol ONLY (never echo JWT).
    conn = await manager.register(
        organization_id=target_org_id,
        user_id=user.user_id,
        websocket=websocket,
        max_per_org=settings.ws_max_connections_per_org,
        max_total=settings.ws_max_total_connections,
    )
    if conn is None:
        log_audit_event("ws.rejected", reason="connection_limit", organization_id=target_org_id)
        await websocket.close(
            code=status.WS_1013_TRY_AGAIN_LATER,
            reason="CONNECTION_LIMIT_REACHED",
        )
        return

    try:
        if selected_subprotocol is not None:
            await websocket.accept(subprotocol=selected_subprotocol)
        else:
            await websocket.accept()

        log_audit_event(
            "ws.connected",
            user_id=user.user_id,
            organization_id=target_org_id,
        )
        ready_ok = await manager.send_json(
            conn,
            {
                "type": "connection.ready",
                "organization_id": str(target_org_id),
                "hindsight_bank_id": f"sentinel-org-{target_org_id}",
                "heartbeat_interval_seconds": settings.ws_heartbeat_interval_seconds,
                "timestamp": _utc_now_iso(),
            },
        )
        if not ready_ok:
            return

        hb_interval = settings.ws_heartbeat_interval_seconds
        hb_timeout = max(settings.ws_heartbeat_timeout_seconds, hb_interval * 1.5)
        revalidate_interval = settings.ws_revalidate_interval_seconds
        next_ping_at = time.monotonic() + hb_interval
        next_revalidate_at = time.monotonic() + revalidate_interval

        while True:
            now = time.monotonic()
            if now - conn.last_seen > hb_timeout:
                log_audit_event("ws.timeout", user_id=user.user_id, organization_id=target_org_id)
                await websocket.close(code=status.WS_1001_GOING_AWAY, reason="HEARTBEAT_TIMEOUT")
                return

            if now >= next_revalidate_at:
                try:
                    reverified = await asyncio.to_thread(verifier.verify_token, token)
                    current_role = await asyncio.to_thread(
                        repository.get_org_member_role,
                        reverified.user_id,
                        target_org_id,
                    )
                    if reverified.user_id != user.user_id or current_role not in _ALLOWED_ROLE_VALUES:
                        log_audit_event(
                            "ws.revoked",
                            user_id=user.user_id,
                            organization_id=target_org_id,
                        )
                        await websocket.close(
                            code=status.WS_1008_POLICY_VIOLATION,
                            reason="SESSION_OR_MEMBERSHIP_REVOKED",
                        )
                        return
                except AppError as exc:
                    if exc.status_code < 500:
                        await websocket.close(
                            code=status.WS_1008_POLICY_VIOLATION,
                            reason=exc.code,
                        )
                        return
                next_revalidate_at = now + revalidate_interval

            wait_seconds = max(0.05, min(next_ping_at - now, next_revalidate_at - now))
            try:
                raw_text = await asyncio.wait_for(websocket.receive_text(), timeout=wait_seconds)
                conn.last_seen = time.monotonic()
                if len(raw_text.encode("utf-8")) > _MAX_INCOMING_MESSAGE_BYTES:
                    continue
                try:
                    frame = json.loads(raw_text)
                except ValueError:
                    continue
                if isinstance(frame, dict):
                    frame_type = frame.get("type")
                    if frame_type == "ping":
                        ok = await manager.send_json(
                            conn,
                            {"type": "pong", "timestamp": _utc_now_iso()},
                        )
                        if not ok:
                            return
                    elif frame_type == "pong":
                        conn.last_seen = time.monotonic()
            except asyncio.TimeoutError:
                if time.monotonic() >= next_ping_at:
                    ok = await manager.send_json(
                        conn,
                        {"type": "ping", "timestamp": _utc_now_iso()},
                    )
                    if not ok:
                        return
                    next_ping_at = time.monotonic() + hb_interval
    except WebSocketDisconnect:
        return
    except asyncio.CancelledError:
        return
    except Exception as exc:
        log_audit_event(
            "ws.error",
            organization_id=target_org_id,
            error_type=type(exc).__name__,
        )
    finally:
        await manager.unregister(conn)
        log_audit_event(
            "ws.disconnected",
            user_id=user.user_id,
            organization_id=target_org_id,
        )
