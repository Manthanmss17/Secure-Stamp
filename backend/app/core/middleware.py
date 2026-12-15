"""
HTTP security middleware, CORS setup, exception redaction, and secure wipe helpers
shared between the Cloud FastAPI app and the local Station Agent FastAPI app.
"""

import logging
import os
import uuid
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

import security_config as _sec_cfg

logger = logging.getLogger("securestamp.middleware")


def configure_app_middleware(app: FastAPI) -> None:
    """Attach strict CORS allowlist, security headers, raw-path dot guard, and redacted 500 handler."""
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_sec_cfg.get_cors_allowed_origins(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-Operator-Token",
            "X-CSRF-Token",
            "X-Station-Token",
            "X-Station-Assertion",
            "X-Client-Target",
        ],
    )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        """Enforces HTTP security headers, API no-store, and raw-path dot-segment containment (Attack #6)."""
        raw_path = (request.scope.get("raw_path") or b"").decode("latin-1", errors="ignore").lower()
        if raw_path.startswith(("/api/forensics/", "/api/v1/forensics/")):
            tail = raw_path.rsplit("/", 1)[-1]
            if tail in (".", "..", "%2e", "%2e%2e", "%252e", "%252e%252e"):
                return JSONResponse(
                    status_code=400,
                    content={"detail": "Invalid path segment in investigation_id."},
                )
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
        )
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if request.url.path.startswith(("/api/", "/admin/")):
            response.headers.setdefault("Cache-Control", "no-store, max-age=0")
        if _sec_cfg.is_production_mode():
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        else:
            from backend.app.core.auth import _is_https_request
            if _is_https_request(request):
                response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if request.url.path.startswith(("/admin/", "/api/fingerprints", "/api/forensics")):
            response.headers.setdefault("Deprecation", "true")
            response.headers.setdefault("X-Deprecated-Alias", "Prefer /api/v1/... canonical endpoints")
        return response

    @app.exception_handler(Exception)
    async def global_exception_handler(request: Request, exc: Exception):
        request_id = uuid.uuid4().hex[:12]
        logger.exception("Unhandled server exception request_id=%s path=%s", request_id, request.url.path)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error.", "request_id": request_id},
        )


def secure_wipe_and_delete(file_path: str) -> None:
    """Best-effort overwrite + unlink of testing-only files inside background tasks."""
    if not file_path or not os.path.exists(file_path):
        return
    try:
        sz = os.path.getsize(file_path)
        if sz > 0:
            with open(file_path, "r+b") as fh:
                fh.write(b"\x00" * sz)
                fh.flush()
                os.fsync(fh.fileno())
    except OSError as exc:
        logger.warning("Failed overwriting %s before delete: %s", file_path, exc)
    try:
        os.remove(file_path)
    except OSError as exc:
        logger.warning("Failed removing %s: %s", file_path, exc)
