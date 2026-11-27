"""
SOC with AI — Aegis Security Layer v1.0 (drop-in hardening pack)
================================================================
Bolts onto the existing FastAPI app with defense-in-depth controls:

  1. Hardened HTTP security headers (CSP, HSTS, COOP, Permissions-Policy)
  2. Per-IP token-bucket rate limiting (general + stricter login bucket)
  3. Failed-login lockout with exponential backoff (fail2ban-style)
  4. Request body size cap (anti payload-bomb)
  5. Lightweight in-line WAF (SQLi, path traversal, XSS, JNDI, SSRF probes)
  6. HMAC-chained, tamper-evident security audit log
  7. Structured request logging with X-Request-ID tracing

Zero external dependencies.

Integration (ONE line, before uvicorn runs):

    from soc_security_enhancer import harden
    app = harden(app)

Environment knobs (all optional):
    SOC_HTTPS=1               → HSTS + upgrade-insecure-requests
    SOC_TRUST_PROXY=1         → trust X-Forwarded-For (only behind your nginx)
    SOC_RATE_PER_MINUTE=120   → general API budget per IP
    SOC_LOGIN_RATE_PER_MINUTE=8
    SOC_LOCKOUT_THRESHOLD=5   → failed logins before lockout
    SOC_LOCKOUT_SECONDS=900   → base lockout (doubles per extra failure)
    SOC_MAX_BODY_BYTES=2097152
    SOC_WAF=0                 → disable WAF rules
    SOC_AUDIT_LOG=logs/security_audit.jsonl
    SOC_SECRET_KEY=...        → HMAC secret for the audit chain
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

__all__ = ["harden", "SecurityConfig", "AuditChain"]

_TRUE = {"1", "true", "yes", "on"}


def _env_bool(name: str, default: bool) -> bool:
    val = os.getenv(name)
    return default if val is None else val.strip().lower() in _TRUE


@dataclass
class SecurityConfig:
    https: bool = field(default_factory=lambda: _env_bool("SOC_HTTPS", False))
    trust_proxy: bool = field(default_factory=lambda: _env_bool("SOC_TRUST_PROXY", False))
    max_body_bytes: int = field(default_factory=lambda: int(os.getenv("SOC_MAX_BODY_BYTES", str(2 * 1024 * 1024))))
    rate_per_minute: int = field(default_factory=lambda: int(os.getenv("SOC_RATE_PER_MINUTE", "120")))
    login_rate_per_minute: int = field(default_factory=lambda: int(os.getenv("SOC_LOGIN_RATE_PER_MINUTE", "8")))
    lockout_threshold: int = field(default_factory=lambda: int(os.getenv("SOC_LOCKOUT_THRESHOLD", "5")))
    lockout_seconds: int = field(default_factory=lambda: int(os.getenv("SOC_LOCKOUT_SECONDS", "900")))
    waf_enabled: bool = field(default_factory=lambda: _env_bool("SOC_WAF", True))
    audit_path: str = field(default_factory=lambda: os.getenv("SOC_AUDIT_LOG", "logs/security_audit.jsonl"))
    access_log_path: str = field(default_factory=lambda: os.getenv("SOC_ACCESS_LOG", "logs/access.jsonl"))
    secret: str = field(default_factory=lambda: os.getenv("SOC_SECRET_KEY") or os.environ.setdefault(
        "SOC_AUDIT_HMAC", "aegis-dev-" + uuid.uuid4().hex))
    exempt_prefixes: tuple = ("/api/health", "/api/monitoring/metrics", "/static/", "/docs",
                              "/openapi.json", "/favicon", "/manifest", "/sw.js", "/api/ws")
    login_paths: tuple = ("/api/auth/login", "/login")


# ── HMAC-chained audit log ───────────────────────────────────────


class AuditChain:
    """Append-only security audit log where every entry commits to the hash
    of the previous one — deleting or editing any single line breaks the
    chain and is detectable via verify()."""

    def __init__(self, path: str, secret: str):
        self._path = path
        self._secret = secret.encode()
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        self._tip = self._read_tip()

    def _read_tip(self) -> str:
        try:
            with open(self._path, "rb") as f:
                f.seek(0, os.SEEK_END)
                if f.tell() == 0:
                    return "GENESIS"
                f.seek(max(0, f.tell() - 8192))
                lines = [l for l in f.read().decode("utf-8", "ignore").splitlines() if l.strip()]
                return json.loads(lines[-1]).get("hash", "GENESIS") if lines else "GENESIS"
        except OSError:
            return "GENESIS"

    def record(self, event: str, **fields: Any) -> None:
        body = json.dumps({"ts": time.time(), "event": event, **fields}, sort_keys=True, default=str)
        with self._lock:
            tip = hmac.new(self._secret, f"{self._tip}|{body}".encode(), hashlib.sha256).hexdigest()
            with open(self._path, "a", encoding="utf-8") as f:
                f.write(json.dumps({"ts": time.time(), "event": event, "hash": tip, "body": body}) + "\n")
            self._tip = tip

    def verify(self) -> dict:
        """Walk the whole chain and report the first tampered line, if any."""
        prev, lineno = "GENESIS", 0
        try:
            with open(self._path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    lineno += 1
                    try:
                        entry = json.loads(line)
                        body = json.loads(entry["body"])
                    except (json.JSONDecodeError, KeyError, TypeError):
                        return {"ok": False, "line": lineno, "reason": "unparseable"}
                    expect = hmac.new(self._secret, f"{prev}|{entry['body']}".encode(), hashlib.sha256).hexdigest()
                    if not hmac.compare_digest(expect, entry.get("hash", "")):
                        return {"ok": False, "line": lineno, "reason": "hash mismatch"}
                    if body.get("event") != entry.get("event"):
                        return {"ok": False, "line": lineno, "reason": "envelope tampered"}
                    prev = entry["hash"]
        except OSError:
            return {"ok": True, "lines": 0}
        return {"ok": True, "lines": lineno}


# ── Rate limiting / login guard ──────────────────────────────────


class _RateLimiter:
    """In-memory token bucket per key. Swap for Redis when multi-worker."""

    def __init__(self, rate: int, per: float = 60.0, max_buckets: int = 50000):
        self.rate, self.per, self.max_buckets = float(rate), per, max_buckets
        self._buckets: dict[str, list] = {}
        self._lock = threading.Lock()

    def check(self, key: str) -> tuple[bool, float]:
        with self._lock:
            if len(self._buckets) > self.max_buckets:
                for k in list(self._buckets)[: self.max_buckets // 2]:
                    del self._buckets[k]
            bucket = self._buckets.setdefault(key, [self.rate, time.monotonic()])
        now = time.monotonic()
        with self._lock:
            bucket[0] = min(self.rate, bucket[0] + (now - bucket[1]) * (self.rate / self.per))
            bucket[1] = now
            if bucket[0] >= 1.0:
                bucket[0] -= 1.0
                return True, 0.0
            return False, (1.0 - bucket[0]) * (self.per / self.rate)


class _LoginGuard:
    """Per-IP failed-login counter with exponential backoff lockout."""

    def __init__(self, threshold: int, base_seconds: int):
        self.threshold, self.base = threshold, base_seconds
        self._fails: dict[str, list] = {}
        self._locked_until: dict[str, float] = {}
        self._lock = threading.Lock()

    def check(self, ip: str) -> tuple[bool, float]:
        with self._lock:
            remaining = self._locked_until.get(ip, 0.0) - time.time()
        return remaining > 0, max(0.0, remaining)

    def success(self, ip: str) -> None:
        with self._lock:
            self._fails.pop(ip, None)
            self._locked_until.pop(ip, None)

    def failure(self, ip: str) -> None:
        now = time.time()
        with self._lock:
            fails = [t for t in self._fails.get(ip, []) if t > now - 3600]
            fails.append(now)
            self._fails[ip] = fails
            if len(fails) >= self.threshold:
                mult = 2 ** min(len(fails) - self.threshold, 5)
                self._locked_until[ip] = now + min(self.base * mult, 3600)


# ── Shared helpers ───────────────────────────────────────────────


def _client_ip(scope: dict, cfg: SecurityConfig) -> str:
    if cfg.trust_proxy:
        xff = dict(scope.get("headers", [])).get(b"x-forwarded-for")
        if xff:
            return xff.decode("latin-1").split(",")[0].strip()
    client = scope.get("client")
    return client[0] if client else "unknown"


async def _deny(send, status: int, detail: str, headers: list | None = None) -> None:
    body = json.dumps({"error": "blocked", "detail": detail}).encode()
    h = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    await send({"type": "http.response.start", "status": status, "headers": h + (headers or [])})
    await send({"type": "http.response.body", "body": body, "more_body": False})


class _AccessLog:
    def __init__(self, path: str):
        self._path = path
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)

    def write(self, record: dict) -> None:
        with self._lock, open(self._path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, default=str) + "\n")


# ── ASGI middlewares ─────────────────────────────────────────────


class _RequestLoggerMiddleware:
    def __init__(self, app, cfg, access):
        self.app, self.cfg, self.access = app, cfg, access

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        rid = uuid.uuid4().hex[:16]
        scope.setdefault("state", {})["request_id"] = rid
        start = time.monotonic()
        status = {"code": 0}
        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
                message.setdefault("headers", []).append((b"x-request-id", rid.encode()))
            await send(message)
        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            path = scope.get("path", "")
            if not path.startswith("/static/"):
                self.access.write({"ts": time.time(), "id": rid, "ip": _client_ip(scope, self.cfg),
                                   "method": scope.get("method"), "path": path, "status": status["code"],
                                   "ms": round((time.monotonic() - start) * 1000, 2)})


class _SecurityHeadersMiddleware:
    def __init__(self, app, cfg):
        self.app = app
        csp = "; ".join([
            "default-src 'self'",
            "script-src 'self' 'unsafe-inline'",
            "style-src 'self' 'unsafe-inline'",
            "img-src 'self' data: blob:",
            "font-src 'self' data:",
            "connect-src 'self' ws: wss:",
            "object-src 'none'",
            "base-uri 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'",
        ] + (["upgrade-insecure-requests"] if cfg.https else []))
        self._headers = [
            (b"content-security-policy", csp.encode()),
            (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"),
            (b"referrer-policy", b"strict-origin-when-cross-origin"),
            (b"cross-origin-opener-policy", b"same-origin"),
            (b"cross-origin-resource-policy", b"same-origin"),
            (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
            (b"x-permitted-cross-domain-policies", b"none"),
        ]
        if cfg.https:
            self._headers.append((b"strict-transport-security",
                                  b"max-age=63072000; includeSubDomains; preload"))

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                existing = {k.lower() for k, _ in message.setdefault("headers", [])}
                for k, v in self._headers:
                    if k not in existing:
                        message["headers"].append((k, v))
            await send(message)
        await self.app(scope, receive, send_wrapper)


class _LoginGuardMiddleware:
    def __init__(self, app, cfg, audit, guard):
        self.app, self.cfg, self.audit, self.guard = app, cfg, audit, guard

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        if scope.get("method") == "POST" and any(path.endswith(p) for p in self.cfg.login_paths):
            ip = _client_ip(scope, self.cfg)
            locked, remaining = self.guard.check(ip)
            if locked:
                self.audit.record("login_locked", ip=ip, retry_in=round(remaining))
                await _deny(send, 429, "too many failed attempts, try again later",
                            [(b"retry-after", str(int(remaining) + 1).encode())])
                return
            status = {"code": 0}
            async def send_wrapper(message):
                if message["type"] == "http.response.start":
                    status["code"] = message["status"]
                await send(message)
            await self.app(scope, receive, send_wrapper)
            if status["code"] in (401, 403):
                self.guard.failure(ip)
                self.audit.record("login_failed", ip=ip)
            elif 200 <= status["code"] < 300:
                self.guard.success(ip)
            return
        await self.app(scope, receive, send)


class _RateLimitMiddleware:
    def __init__(self, app, cfg, audit, limiter, login_limiter):
        self.app, self.cfg, self.audit = app, cfg, audit
        self.limiter, self.login_limiter = limiter, login_limiter

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        if path == "/" or any(path.startswith(p) for p in self.cfg.exempt_prefixes):
            await self.app(scope, receive, send)
            return
        ip = _client_ip(scope, self.cfg)
        is_login = any(path.endswith(p) for p in self.cfg.login_paths)
        ok, retry = (self.login_limiter if is_login else self.limiter).check(ip)
        if not ok:
            self.audit.record("rate_limited", ip=ip, path=path[:200], login=is_login)
            await _deny(send, 429, "rate limit exceeded",
                        [(b"retry-after", str(int(retry) + 1).encode())])
            return
        await self.app(scope, receive, send)


_WAF_RULES = (
    ("sqli", re.compile(r"(\bunion\b.{0,40}\bselect\b)|(\bor\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w)"
                        r"|(\bdrop\b\s+\btable\b)|(\bxp_cmdshell\b)|(\bsleep\s*\(\s*\d+\s*\))", re.I | re.S)),
    ("path_traversal", re.compile(r"(\.\.[\\/])|(%2e%2e%2f)|(%252e%252e%252f)|(%c0%ae)", re.I)),
    ("xss", re.compile(r"(<\s*script[^>]*>)|(<\s*svg[^>]*onload)|(javascript\s*:)|(data\s*:\s*text/html)", re.I)),
    ("jndi", re.compile(r"\$\{jndi:", re.I)),
    ("ssrf_probe", re.compile(r"(169\.254\.169\.254)|(169\.254\.170\.2)|(metadata\.google\.internal)", re.I)),
)


class _WafMiddleware:
    def __init__(self, app, cfg, audit):
        self.app, self.cfg, self.audit = app, cfg, audit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not self.cfg.waf_enabled:
            await self.app(scope, receive, send)
            return
        raw = (scope.get("raw_path") or b"").decode("latin-1", "ignore")
        query = scope.get("query_string", b"").decode("latin-1", "ignore")
        target = unquote(unquote(raw + "?" + query))
        for name, rx in _WAF_RULES:
            if rx.search(target):
                self.audit.record("waf_block", rule=name, ip=_client_ip(scope, self.cfg), path=raw[:200])
                await _deny(send, 403, "request blocked by WAF", [(b"retry-after", b"5")])
                return
        await self.app(scope, receive, send)


class _BodyLimitMiddleware:
    def __init__(self, app, cfg, audit):
        self.app, self.cfg, self.audit = app, cfg, audit

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            cl = dict(scope.get("headers", [])).get(b"content-length")
            if cl:
                try:
                    size = int(cl)
                except ValueError:
                    size = 0
                if size > self.cfg.max_body_bytes:
                    self.audit.record("body_too_large", ip=_client_ip(scope, self.cfg), size=size)
                    await _deny(send, 413, "payload too large")
                    return
        await self.app(scope, receive, send)


# ── Public entry point ───────────────────────────────────────────


def harden(app, cfg: SecurityConfig | None = None):
    """Wrap an existing FastAPI/Starlette app with the full Aegis stack.

    Returns the same app object (middleware is attached in place), so
    `uvicorn server_v2:app` and gunicorn both keep working.
    """
    cfg = cfg or SecurityConfig()
    audit = AuditChain(cfg.audit_path, cfg.secret)
    limiter = _RateLimiter(cfg.rate_per_minute)
    login_limiter = _RateLimiter(cfg.login_rate_per_minute, max_buckets=20000)
    guard = _LoginGuard(cfg.lockout_threshold, cfg.lockout_seconds)
    access = _AccessLog(cfg.access_log_path)

    app.add_middleware(_BodyLimitMiddleware, cfg=cfg, audit=audit)
    app.add_middleware(_WafMiddleware, cfg=cfg, audit=audit)
    app.add_middleware(_RateLimitMiddleware, cfg=cfg, audit=audit,
                       limiter=limiter, login_limiter=login_limiter)
    app.add_middleware(_LoginGuardMiddleware, cfg=cfg, audit=audit, guard=guard)
    app.add_middleware(_SecurityHeadersMiddleware, cfg=cfg)
    app.add_middleware(_RequestLoggerMiddleware, cfg=cfg, access=access)
    app.state.aegis_audit = audit
    return app
