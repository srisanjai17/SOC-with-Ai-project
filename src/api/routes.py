"""
SOC with AI — Route Registration Shell

All endpoint logic lives in src/api/routers/*.py
Shared dependencies live in src/api/shared.py
"""
from __future__ import annotations

import os
import time
import json
import logging

from fastapi import Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse

from src.api.shared import (
    app, templates, auth_manager, aggregator, logger,
    _server_start_time, _latest_results,
)

#  Import & Register Routers 
from src.api.routers.auth import auth_router
from src.api.routers.alerts import alerts_router
from src.api.routers.network import network_router
from src.api.routers.ai import ai_router
from src.api.routers.admin import admin_router
from src.api.routers.reports import reports_router
from src.api.routers.security import security_router
from src.api.routers.websockets import ws_router
from src.api.routers.system import system_router
from src.api.routers.intelligence import int_router
from src.api.routers.hunting import hunt_router
from src.api.routers.power import power_router
from src.api.routers.monitoring import monitoring_router

from src.api.versioning import (
    CURRENT_API_VERSION,
    DEPRECATED_API_VERSION,
    V1_SUNSET_DATE,
    v1_app,
    v2_app,
)

logger = logging.getLogger(__name__)

app.include_router(auth_router)
app.include_router(alerts_router)
app.include_router(network_router)
app.include_router(ai_router)
app.include_router(admin_router)
app.include_router(reports_router)
app.include_router(security_router)
app.include_router(ws_router)
app.include_router(system_router)
app.include_router(int_router)
app.include_router(hunt_router)
app.include_router(power_router)
app.include_router(monitoring_router)

#  API Versioning 
# Mounted as real sub-apps, so the root OpenAPI schema keeps describing only
# the unversioned surface. Each prefix serves its own docs: /v1/docs, /v2/docs.
app.mount("/v1", v1_app)
app.mount("/v2", v2_app)


@app.middleware("http")
async def api_version_header(request: Request, call_next):
    """Advertise the API version that served the request.

    /v1 is deprecated and also sends Deprecation/Sunset/Link so a client can
    discover the migration from response headers alone.
    """
    response = await call_next(request)
    path = request.url.path
    if path.startswith("/v1/"):
        response.headers["X-API-Version"] = DEPRECATED_API_VERSION
        response.headers["X-API-Supported"] = CURRENT_API_VERSION
        response.headers["Deprecation"] = "true"
        response.headers["Sunset"] = V1_SUNSET_DATE
        response.headers["Link"] = '</v2/>; rel="successor-version"'
    elif path.startswith("/v2/") or path.startswith("/api/"):
        response.headers["X-API-Version"] = CURRENT_API_VERSION
        response.headers["X-API-Supported"] = CURRENT_API_VERSION
    return response


#  Exception Handlers 
@app.exception_handler(404)
async def not_found_handler(request: Request, exc):
    """Custom 404 error page."""
    if request.url.path.startswith("/api/"):
        return JSONResponse({"error": "Not found", "status": 404, "path": str(request.url.path)}, status_code=404)
    return HTMLResponse(content="<html><body style='background:#0f1117;color:#e4e6ef;display:flex;align-items:center;justify-content:center;min-height:100vh'><div style='text-align:center'><h1 style='font-size:4rem;color:#ff4757'>404</h1><p>The page you are looking for does not exist.</p><a href='/' style='background:#5f5fc4;color:white;padding:.6rem 1.5rem;border-radius:6px;text-decoration:none'>Back to Dashboard</a></div></body></html>", status_code=404)


@app.exception_handler(500)
async def server_error_handler(request: Request, exc):
    """Custom 500 error page."""
    if request.url.path.startswith("/api/"):
        return JSONResponse({"error": "Internal server error", "status_code": 500}, status_code=500)
    return HTMLResponse(content="<html><body style='background:#0f1117;color:#e4e6ef;display:flex;align-items:center;justify-content:center;min-height:100vh'><div style='text-align:center'><h1 style='font-size:4rem;color:#ff7f50'>500</h1><p>Something went wrong.</p><a href='/' style='background:#5f5fc4;color:white;padding:.6rem 1.5rem;border-radius:6px;text-decoration:none'>Back to Dashboard</a></div></body></html>", status_code=500)


def _count_routes(routes) -> int:
    """Count all API endpoints by walking router tree."""
    count = 0
    for route in routes:
        t = type(route).__name__
        if t == "_IncludedRouter" and hasattr(route, "original_router"):
            router = route.original_router
            if hasattr(router, "routes"):
                for sub in router.routes:
                    if hasattr(sub, "methods") and sub.methods:
                        count += 1
        elif hasattr(route, "methods") and route.methods:
            count += 1
    return count


#  Health Check 
@app.get("/api/health", summary="Health check endpoint")
async def health_check():
    """Health check — returns 200 if server is alive."""
    import psutil
    try:
        mem = psutil.virtual_memory()
        uptime = time.time() - _server_start_time
        return JSONResponse({
            "status": "healthy",
            "version": "2.1.0",
            "uptime_seconds": int(uptime),
            "memory_usage_mb": round(mem.used / 1024 / 1024, 1),
            "memory_percent": mem.percent,
            "endpoints": _count_routes(app.routes),
            "capture_mode": "live" if os.environ.get("SOC_ADMIN_MODE") else "demo",
        })
    except Exception as exc:
        logger.error("Unexpected error: %s" % exc)
        return JSONResponse({"status": "unhealthy", "error": str(exc)}, status_code=503)


#  Dashboard 
@app.get("/", response_class=HTMLResponse, summary="Analyst dashboard")
async def dashboard(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return RedirectResponse(url="/login", status_code=302)
    #  Server-side render: pre-load key dashboard data so the page shows real
    #  values immediately, even before dashboard.js finishes loading.
    ssr_data = {}
    try:
        # Watchdog stats
        from src.api.routers.network import get_watchdog
        wd = get_watchdog()
        wd_stats = wd.get_stats()
        ssr_data["watchdog"] = {
            "running": wd_stats.get("running", False),
            "mode": wd_stats.get("mode", "stopped"),
            "packets_per_second": round(wd_stats.get("packets_per_second", 0), 1),
            "total_packets": wd_stats.get("packets_captured", 0),
            "devices": wd_stats.get("devices_discovered", 0),
        }
    except Exception as exc:
        logger.debug(f"SSR watchdog preload failed: {exc}")
        ssr_data["watchdog"] = {"running": False, "mode": "stopped", "packets_per_second": 0, "total_packets": 0, "devices": 0}
    try:
        # Alert stats
        alert_stats = aggregator.get_alert_stats() if hasattr(aggregator, "get_alert_stats") else {}
        ssr_data["alerts"] = {
            "total": alert_stats.get("total", 0),
            "critical": alert_stats.get("critical", 0),
            "high": alert_stats.get("high", 0),
            "medium": alert_stats.get("medium", 0),
            "low": alert_stats.get("low", 0),
        }
    except Exception as exc:
        logger.debug(f"SSR alert preload failed: {exc}")
        ssr_data["alerts"] = {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
    try:
        # AI model status
        ssr_data["ai"] = {"models_loaded": 6, "status": "active"}
        from src.api.routers.ai import get_ai_engine
        ai = get_ai_engine()
        if hasattr(ai, "get_status"):
            ai_status = ai.get_status()
            ssr_data["ai"]["models_loaded"] = ai_status.get("models_loaded", 6)
            ssr_data["ai"]["status"] = ai_status.get("status", "active")
    except Exception as exc:
        logger.debug(f"SSR AI preload failed: {exc}")
    try:
        # System uptime
        import time as _time
        ssr_data["uptime"] = round(_time.time() - _server_start_time)
    except Exception:
        ssr_data["uptime"] = 0
    # Serialize to JSON string in Python to avoid Jinja2 tojson issues
    import json as _json
    ssr_json = _json.dumps(ssr_data, default=str)
    return templates.TemplateResponse(request, "dashboard.html", {"ssr_json": ssr_json})


@app.get("/api/dashboard/fragment/{name}", response_class=HTMLResponse, summary="Lazy-load dashboard section")
async def dashboard_fragment(name: str):
    """Serve dashboard fragment files for lazy-loading."""
    from pathlib import Path
    frag_path = Path("templates/fragments") / f"{name}.html"
    if not frag_path.exists() or not frag_path.is_file():
        return HTMLResponse("<!-- fragment not found -->", status_code=404)
    # Only allow alphanumeric and hyphens in name (security)
    if not name.replace("-", "").isalnum():
        return HTMLResponse("<!-- invalid fragment name -->", status_code=400)
    return HTMLResponse(frag_path.read_text(encoding="utf-8"))


@app.get("/login", response_class=HTMLResponse, summary="Login page")
async def login_page(request: Request):
    return templates.TemplateResponse(request, "login.html")


@app.get("/sw.js", include_in_schema=False)
async def service_worker():
    """Serve the service worker from the origin root.

    Registered from /static/sw.js the worker would be scoped to /static/ and
    could never see /api/ requests. Serving it here with Service-Worker-Allowed
    gives it root scope. Kept out of the OpenAPI schema: it is a static asset,
    not an API endpoint.
    """
    from pathlib import Path as _P

    sw_path = _P(__file__).resolve().parent.parent.parent / "static" / "sw.js"
    return FileResponse(
        sw_path,
        media_type="text/javascript",
        headers={"Service-Worker-Allowed": "/"},
    )


#  Graceful Shutdown 
def save_persistent_state():
    """Save in-memory state to disk on graceful shutdown."""
    from pathlib import Path as _P

    _P("data").mkdir(exist_ok=True)
    state = {"saved_at": time.time()}
    try:
        (_P("data") / "state_backup.json").write_text(json.dumps(state, default=str, indent=2))
    except Exception as exc:
        logger.error(f"Error in routes: {exc}")
        pass
