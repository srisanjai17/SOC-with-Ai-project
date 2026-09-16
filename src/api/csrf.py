"""CSRF Token Protection for the SOC with AI dashboard.

Provides per-session CSRF tokens that prevent cross-site request forgery.
Every POST/PUT/PATCH request must include a valid CSRF token.

Flow:
1. On login, server generates a CSRF token and sets it as a cookie
2. Dashboard JS reads the cookie and includes it in X-CSRF-Token header
3. Server validates the header matches the session's stored token
4. Tokens expire with the session
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import Optional

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse


# Paths that don't need CSRF protection (GETs, health checks, static files)
CSRF_EXEMPT_PATHS = {
    "/api/health",
    "/api/csrf-token",
    "/api/auth/login",  # Login is the bootstrap — creates the CSRF token
    "/api/auth/logout",  # Logout should always work
    "/login",
    "/docs",
    "/redoc",
    "/openapi.json",
}

# HTTP methods that need CSRF protection
CSRF_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class CSRFManager:
    """Manages CSRF tokens per session."""

    def __init__(self):
        self._tokens: dict[str, dict] = {}  # session_id -> {token, created_at}

    def generate_token(self, session_id: str) -> str:
        """Generate a CSRF token for a session."""
        token = secrets.token_hex(32)
        self._tokens[session_id] = {
            "token": token,
            "created_at": time.time(),
        }
        return token

    def validate_token(self, session_id: str, token: str) -> bool:
        """Validate a CSRF token against the session's stored token."""
        if not session_id or not token:
            return False

        stored = self._tokens.get(session_id)
        if not stored:
            return False

        # Check expiry (8 hours, matching session TTL)
        if time.time() - stored["created_at"] > 8 * 3600:
            self._tokens.pop(session_id, None)
            return False

        # Constant-time comparison to prevent timing attacks
        return hmac.compare_digest(stored["token"], token)

    def invalidate_token(self, session_id: str):
        """Remove the CSRF token for a session (on logout)."""
        self._tokens.pop(session_id, None)


# Singleton instance
csrf_manager = CSRFManager()


class CSRFMiddleware(BaseHTTPMiddleware):
    """Middleware that validates CSRF tokens on state-changing requests."""

    async def dispatch(self, request: Request, call_next):
        # Skip non-state-changing methods
        if request.method not in CSRF_METHODS:
            return await call_next(request)

        # Skip exempt paths
        path = request.url.path
        if path in CSRF_EXEMPT_PATHS:
            return await call_next(request)

        # Skip any Authorization-header-authenticated request (API key or session
        # token). Header-based auth cannot be abused cross-site by a browser form
        # or fetch, so CSRF protection only applies to cookie-based requests.
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            return await call_next(request)

        # Skip WebSocket upgrade requests
        if request.headers.get("upgrade", "").lower() == "websocket":
            return await call_next(request)

        # Skip requests without session cookie (not logged in)
        session_id = request.cookies.get("soc_session")
        if not session_id:
            return await call_next(request)

        # Get CSRF token from header or form body
        csrf_token = request.headers.get("X-CSRF-Token", "")

        # Also check form data if no header
        if not csrf_token and request.method in ("POST", "PUT", "PATCH"):
            content_type = request.headers.get("content-type", "")
            if "application/x-www-form-urlencoded" in content_type:
                form = await request.form()
                csrf_token = form.get("csrf_token", "")

        # Validate
        if not csrf_token or not csrf_manager.validate_token(session_id, csrf_token):
            return JSONResponse(
                {
                    "error": "CSRF token missing or invalid",
                    "detail": "Include X-CSRF-Token header with a valid token",
                    "code": "CSRF_FAILED",
                },
                status_code=403,
            )

        return await call_next(request)
