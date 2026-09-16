"""Security middleware and validation for the SOC with AI.

Provides:
  - Input validation helpers for API endpoints
  - Rate limiter (per-IP, sliding window)
  - Security headers middleware
  - Safe error responses (no info leakage)
  - Request size limits
"""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from functools import wraps
from typing import Any, Optional

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
import logging

logger = logging.getLogger(__name__)


#  Input Validation 

class InputValidator:
    """Validate and sanitize API inputs."""

    # Max sizes
    MAX_ALERT_BATCH_SIZE = 50_000
    MAX_ALERT_TITLE_LEN = 500
    MAX_ALERT_DESC_LEN = 5_000
    MAX_CHAT_QUERY_LEN = 1_000
    MAX_NOTE_LEN = 2_000
    MAX_ANALYST_ID_LEN = 100
    MAX_ADAPTER_NAME_LEN = 50
    MAX_CONFIG_VALUE_LEN = 2_000

    # Allowed adapter names
    ALLOWED_ADAPTERS = {"splunk", "elk", "xsoar", "phantom"}

    # Allowed dataset names
    ALLOWED_DATASETS = {"cicids", "cert", "nslkdd"}

    # Allowed severity values
    ALLOWED_SEVERITIES = {"critical", "high", "medium", "low", "info"}

    # Allowed categories
    ALLOWED_CATEGORIES = {
        "malware", "phishing", "brute_force", "data_exfiltration",
        "lateral_movement", "credential_access", "command_and_control",
        "initial_access", "persistence", "execution", "defense_evasion",
        "discovery", "unknown", "alert", "dns", "http", "tls",
        "ssh", "smtp", "ftp", "vpn", "dhcp", "file_transfer",
        "netflow", "fileinfo", "dns_query", "software", "threat_intel",
    }

    # IP regex (IPv4)
    IP_REGEX = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')

    @classmethod
    def validate_alert_batch(cls, alerts: list) -> tuple[list, Optional[str]]:
        """Validate a batch of alerts. Returns (validated_alerts, error_message)."""
        if len(alerts) > cls.MAX_ALERT_BATCH_SIZE:
            return [], f"Batch too large: {len(alerts)} alerts (max {cls.MAX_ALERT_BATCH_SIZE})"

        validated = []
        for i, alert in enumerate(alerts):
            if not isinstance(alert, dict):
                continue

            # Sanitize string fields
            title = str(alert.get("title", ""))[:cls.MAX_ALERT_TITLE_LEN]
            description = str(alert.get("description", ""))[:cls.MAX_ALERT_DESC_LEN]

            # Validate severity
            severity = str(alert.get("severity", "medium")).lower()
            if severity not in cls.ALLOWED_SEVERITIES:
                severity = "medium"

            # Validate category
            category = str(alert.get("category", "unknown")).lower()
            if category not in cls.ALLOWED_CATEGORIES:
                category = "unknown"

            # Validate confidence (0-1)
            confidence = alert.get("confidence", 0.5)
            try:
                confidence = max(0.0, min(1.0, float(confidence)))
            except (TypeError, ValueError) as exc:
                logger.warning("Validation/parse error: %s" % exc)
                confidence = 0.5

            # Validate asset_criticality (0-1)
            asset_crit = alert.get("asset_criticality", 0.5)
            try:
                asset_crit = max(0.0, min(1.0, float(asset_crit)))
            except (TypeError, ValueError) as exc:
                logger.warning("Validation/parse error: %s" % exc)
                asset_crit = 0.5

            # Sanitize metadata IPs
            metadata = alert.get("metadata", {})
            if isinstance(metadata, dict):
                for ip_field in ["source_ip", "destination_ip"]:
                    ip_val = str(metadata.get(ip_field, ""))
                    if ip_val and not cls.IP_REGEX.match(ip_val):
                        # Not a valid IP — could be a hostname, keep it but flag
                        pass
                # Sanitize user/hostname to prevent injection
                for str_field in ["user", "hostname", "process_name"]:
                    val = str(metadata.get(str_field, ""))
                    if len(val) > 200:
                        metadata[str_field] = val[:200]

            validated.append({
                **alert,
                "title": title,
                "description": description,
                "severity": severity,
                "category": category,
                "confidence": confidence,
                "asset_criticality": asset_crit,
                "metadata": metadata,
            })

        return validated, None

    @classmethod
    def validate_feedback_request(cls, data: dict) -> tuple[dict, Optional[str]]:
        """Validate feedback request fields."""
        alert_id = str(data.get("alert_id", ""))
        if not alert_id or len(alert_id) > 200:
            return {}, "Invalid alert_id"

        analyst_id = str(data.get("analyst_id", "analyst"))[:cls.MAX_ANALYST_ID_LEN]
        note = str(data.get("note", ""))[:cls.MAX_NOTE_LEN]

        is_tp = data.get("is_true_positive")
        if not isinstance(is_tp, bool):
            return {}, "is_true_positive must be a boolean"

        composite_score = data.get("composite_score", 5.0)
        try:
            composite_score = max(0.0, min(10.0, float(composite_score)))
        except (TypeError, ValueError) as exc:
            logger.warning("Validation/parse error: %s" % exc)
            composite_score = 5.0

        return {
            "alert_id": alert_id,
            "is_true_positive": is_tp,
            "analyst_id": analyst_id,
            "note": note,
            "composite_score": composite_score,
        }, None

    @classmethod
    def validate_chat_query(cls, query: str) -> tuple[str, Optional[str]]:
        """Validate and sanitize chat query."""
        if not query or not isinstance(query, str):
            return "", "Query is required"

        query = query.strip()[:cls.MAX_CHAT_QUERY_LEN]
        if not query:
            return "", "Query cannot be empty"

        # Strip potential injection patterns
        # Allow normal text but remove script tags and control characters
        query = re.sub(r'<[^>]+>', '', query)  # Remove HTML tags
        query = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', '', query)  # Remove control chars

        return query, None

    @classmethod
    def validate_adapter_name(cls, name: str) -> tuple[str, Optional[str]]:
        """Validate adapter name."""
        name = str(name).lower().strip()[:cls.MAX_ADAPTER_NAME_LEN]
        if name not in cls.ALLOWED_ADAPTERS:
            return "", f"Unknown adapter: {name}. Allowed: {', '.join(sorted(cls.ALLOWED_ADAPTERS))}"
        return name, None

    @classmethod
    def validate_dataset_name(cls, name: str) -> tuple[str, Optional[str]]:
        """Validate dataset name."""
        name = str(name).lower().strip()[:20]
        if name not in cls.ALLOWED_DATASETS:
            return "", f"Unknown dataset: {name}. Allowed: {', '.join(sorted(cls.ALLOWED_DATASETS))}"
        return name, None

    @classmethod
    def validate_limit(cls, limit: Any, default: int = 10, max_val: int = 1000) -> int:
        """Validate a numeric limit parameter."""
        try:
            limit = int(limit)
            return max(1, min(max_val, limit))
        except (TypeError, ValueError) as exc:
            logger.warning("Validation/parse error: %s" % exc)
            return default


#  Rate Limiter 

class RateLimiter:
    """Sliding window rate limiter per IP address (thread-safe)."""

    def __init__(self, max_requests: int = 100, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._requests: dict[str, list[float]] = defaultdict(list)
        self._lock = threading.Lock()

    def is_allowed(self, key: str) -> bool:
        """Check if a request is allowed. Returns True if under the limit."""
        now = time.time()
        window_start = now - self.window_seconds

        with self._lock:
            # Clean old entries
            self._requests[key] = [
                t for t in self._requests[key] if t > window_start
            ]

            if len(self._requests[key]) >= self.max_requests:
                return False

            self._requests[key].append(now)
            return True

    def get_retry_after(self, key: str) -> int:
        """Returns seconds until the next request would be allowed."""
        with self._lock:
            if not self._requests[key]:
                return 0
            oldest = min(self._requests[key])
            return max(0, int(oldest + self.window_seconds - time.time()))

    def cleanup(self):
        """Remove expired entries."""
        now = time.time()
        window_start = now - self.window_seconds
        with self._lock:
            empty_keys = [
                k for k, v in self._requests.items()
                if not v or max(v) < window_start
            ]
            for k in empty_keys:
                del self._requests[k]


# Global rate limiter instance
rate_limiter = RateLimiter(max_requests=500, window_seconds=60)


#  Security Headers Middleware 

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add security headers to all responses."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)

        # Security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"

        # CSP — allow dashboard resources but block API response embedding
        path = request.url.path
        if path.startswith("/static/") or path in ("/", "", "/login"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; "
                "connect-src 'self' ws: wss: http://127.0.0.1:8005 http://localhost:8005; "
                "img-src 'self' data:; "
                "font-src 'self'"
            )
        elif path.startswith("/api/"):
            response.headers["Content-Security-Policy"] = "default-src 'none'"

        return response


#  Rate Limit Middleware 

class RateLimitMiddleware(BaseHTTPMiddleware):
    """Apply rate limiting to all API endpoints."""

    # Endpoints that are exempt from rate limiting (read-only, low cost)
    EXEMPT_PATHS = {
        "/", "/login", "/api/stats", "/api/ws/stats",
        "/api/onboarding/status", "/api/onboarding/test-capture",
        "/api/watchdog/stats", "/api/watchdog/devices", "/api/watchdog/activity", "/api/watchdog/flows",
        "/api/admin/check", "/api/capture/status", "/api/capture/feed",
        "/api/network/stats", "/api/network/interfaces", "/api/network/position",
        "/api/training/status", "/api/trust/summary", "/api/ai/status",
        "/api/health",
        # Dashboard polling endpoints (read-only)
        "/api/incidents/timeline", "/api/incidents/metrics",
        "/api/scorer", "/api/compliance/stats", "/api/compliance/verify",
        "/api/feedback-metrics", "/api/model-monitor/summary",
        "/api/model-monitor/metrics", "/api/firewall/rules",
        "/api/pipeline/responses", "/api/soar", "/api/webhooks",
        "/api/system/metrics", "/api/system/health",
        "/api/system/notifications", "/api/system/shortcuts",
        "/api/command-palette",
    }

    async def dispatch(self, request: Request, call_next):
        # Skip rate limiting for exempt paths and static assets
        path = request.url.path
        if path in self.EXEMPT_PATHS or path.startswith("/static") or path.startswith("/api/model-monitor/") or path.startswith("/api/hunt/") or path.startswith("/api/playbooks") or path.startswith("/api/power/") or path.startswith("/api/threat-intel/"):
            return await call_next(request)

        # Get client IP
        client_ip = request.client.host if request.client else "unknown"
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            client_ip = forwarded.split(",")[0].strip()

        # Check rate limit
        if not rate_limiter.is_allowed(client_ip):
            retry_after = rate_limiter.get_retry_after(client_ip)
            return JSONResponse(
                status_code=429,
                content={
                    "error": "Rate limit exceeded",
                    "retry_after": retry_after,
                },
                headers={"Retry-After": str(retry_after)},
            )

        return await call_next(request)


#  Request Size Limiter 

MAX_REQUEST_BODY = 10 * 1024 * 1024  # 10 MB


class RequestSizeMiddleware(BaseHTTPMiddleware):
    """Reject requests with oversized bodies."""

    async def dispatch(self, request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length and int(content_length) > MAX_REQUEST_BODY:
            return JSONResponse(
                status_code=413,
                content={"error": "Request body too large", "max_bytes": MAX_REQUEST_BODY},
            )
        return await call_next(request)


#  Safe Error Handler 

def safe_error_response(status_code: int, message: str) -> JSONResponse:
    """Return a safe error response that doesn't leak internal details."""
    return JSONResponse(
        status_code=status_code,
        content={
            "error": message,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        },
    )


#  WebSocket Rate Limiter 

class WebSocketRateLimiter:
    """Rate limiter specifically for WebSocket connections (thread-safe)."""

    def __init__(self, max_connections_per_ip: int = 5):
        self.max_connections = max_connections_per_ip
        self._connections: dict[str, int] = defaultdict(int)
        self._lock = threading.Lock()

    def can_connect(self, ip: str) -> bool:
        with self._lock:
            return self._connections[ip] < self.max_connections

    def register(self, ip: str):
        with self._lock:
            self._connections[ip] += 1

    def unregister(self, ip: str):
        with self._lock:
            self._connections[ip] = max(0, self._connections[ip] - 1)
            if self._connections[ip] == 0:
                del self._connections[ip]


ws_rate_limiter = WebSocketRateLimiter(max_connections_per_ip=5)


#  CORS Middleware 

class CORSSecurityMiddleware(BaseHTTPMiddleware):
    """Strict CORS: only allow same-origin requests."""

    ALLOWED_ORIGINS = {
        "http://127.0.0.1:8002",
        "http://localhost:8002",
        "http://127.0.0.1:8003",
        "http://localhost:8003",
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://127.0.0.1:8005",
        "http://localhost:8005",
    }

    async def dispatch(self, request: Request, call_next):
        origin = request.headers.get("origin", "")

        if request.method == "OPTIONS":
            # Preflight: only allow if origin is trusted
            if origin in self.ALLOWED_ORIGINS:
                response = Response(status_code=204)
                response.headers["Access-Control-Allow-Origin"] = origin
                response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
                response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type, X-Request-ID"
                response.headers["Access-Control-Allow-Credentials"] = "true"
                response.headers["Access-Control-Max-Age"] = "600"
                return response
            else:
                return Response(status_code=403, content="Origin not allowed")

        response = await call_next(request)

        # Add CORS headers to actual responses
        if origin in self.ALLOWED_ORIGINS:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
        elif not origin:
            # Same-origin requests (no Origin header) — allow
            response.headers["Access-Control-Allow-Origin"] = "self"

        return response


#  Request ID Middleware 

class RequestIDMiddleware(BaseHTTPMiddleware):
    """Attach a unique request ID to every request for audit correlation."""

    async def dispatch(self, request: Request, call_next):
        import secrets as _secrets
        request_id = request.headers.get("X-Request-ID") or _secrets.token_hex(16)
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-API-Version"] = "2.0"
        return response


#  Audit Trail Middleware 

class AuditTrailMiddleware(BaseHTTPMiddleware):
    """Log all mutating requests (POST/PUT/DELETE) for compliance."""

    # Paths that contain sensitive data (redacted in logs)
    SENSITIVE_PATHS = {"/api/auth/login", "/api/auth/password"}

    async def dispatch(self, request: Request, call_next):
        if request.method not in ("POST", "PUT", "DELETE", "PATCH"):
            return await call_next(request)

        path = request.url.path
        client_ip = request.client.host if request.client else "unknown"
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            client_ip = forwarded.split(",")[0].strip()

        import time as _time
        start = _time.time()
        response = await call_next(request)
        elapsed = round((_time.time() - start) * 1000, 1)

        # Redact sensitive paths
        log_path = path if path not in self.SENSITIVE_PATHS else path + " [redacted]"

        request_id = getattr(request.state, "request_id", "unknown")
        status = response.status_code
        level = "warn" if status >= 400 else "info"

        try:
            from src.api.audit import audit_logger, AuditAction
            if hasattr(audit_logger, 'log'):
                audit_logger.log(
                    AuditAction.API_ACCESS if hasattr(AuditAction, 'API_ACCESS') else AuditAction.LOGIN,
                    username="system",
                    ip_address=client_ip,
                    detail={
                        "method": request.method,
                        "path": log_path,
                        "status": status,
                        "elapsed_ms": elapsed,
                        "request_id": request_id,
                    },
                )
        except Exception as exc:
            logger.error(f"Error in security: {exc}")
            pass  # Never break the request for audit logging failures

        return response
