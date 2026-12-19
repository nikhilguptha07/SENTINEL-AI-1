"""Structured application errors and global FastAPI exception handlers."""

from __future__ import annotations

import re
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from backend.app.core.sanitization import redact_for_external, redact_metadata_dict

_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def generate_request_id() -> str:
    """Generate a short traceable request identifier."""
    return f"req_{uuid4().hex[:16]}"


def get_request_id(request: Request) -> str:
    """Retrieve or generate a request_id attached to the current request state."""
    request_id = getattr(request.state, "request_id", None)
    if not request_id:
        request_id = generate_request_id()
        request.state.request_id = request_id
    return str(request_id)


class RequestIDMiddleware(BaseHTTPMiddleware):
    """Attach a unique ``request_id`` to every incoming request and response header."""

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        incoming_id = request.headers.get("X-Request-ID", "").strip()
        request_id = (
            incoming_id
            if incoming_id and _SAFE_REQUEST_ID_RE.fullmatch(incoming_id)
            else generate_request_id()
        )
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response


class AppError(Exception):
    """Domain/API exception rendered in the shared contract error envelope."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        safe_message = redact_for_external(message)
        safe_details = redact_metadata_dict(details)
        super().__init__(safe_message)
        self.status_code = status_code
        self.code = code
        self.message = safe_message
        self.details = safe_details


def error_envelope_response(
    *,
    status_code: int,
    code: str,
    message: str,
    request_id: str,
    details: dict[str, Any] | None = None,
) -> JSONResponse:
    """Build a JSONResponse adhering strictly to docs/API_CONTRACT.md error envelope."""
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "code": code,
                "message": redact_for_external(message),
                "details": redact_metadata_dict(details),
                "request_id": request_id,
            }
        },
        headers={"X-Request-ID": request_id},
    )


def _http_code_for_status(status_code: int) -> str:
    mapping = {
        400: "BAD_REQUEST",
        401: "UNAUTHORIZED",
        403: "FORBIDDEN",
        404: "NOT_FOUND",
        409: "CONFLICT",
        422: "VALIDATION_ERROR",
        429: "RATE_LIMITED",
        502: "BAD_GATEWAY",
        503: "SERVICE_UNAVAILABLE",
    }
    return mapping.get(status_code, "HTTP_ERROR")


def register_exception_handlers(app: FastAPI) -> None:
    """Register global exception handlers returning the contract error envelope."""

    @app.exception_handler(AppError)
    async def handle_app_error(request: Request, exc: AppError) -> JSONResponse:
        return error_envelope_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            details=exc.details,
            request_id=get_request_id(request),
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        safe_errors = [
            {
                "loc": [redact_for_external(str(part)) for part in err.get("loc", [])],
                "msg": redact_for_external(str(err.get("msg", "Invalid value"))),
                "type": str(err.get("type", "value_error")),
            }
            for err in exc.errors()
        ]
        return error_envelope_response(
            status_code=422,
            code="VALIDATION_ERROR",
            message="Request validation failed.",
            details={"errors": safe_errors},
            request_id=get_request_id(request),
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        request: Request,
        exc: StarletteHTTPException,
    ) -> JSONResponse:
        detail = exc.detail if isinstance(exc.detail, str) else "Request failed."
        return error_envelope_response(
            status_code=exc.status_code,
            code=_http_code_for_status(exc.status_code),
            message=detail,
            details={},
            request_id=get_request_id(request),
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, _exc: Exception) -> JSONResponse:
        return error_envelope_response(
            status_code=500,
            code="INTERNAL_SERVER_ERROR",
            message="An unexpected internal error occurred.",
            details={},
            request_id=get_request_id(request),
        )
