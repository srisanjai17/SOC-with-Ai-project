"""Explicit version prefixes for the SOC API.

The historical surface is unversioned (``/api/...``) and keeps working
unchanged.  This module re-exposes the same routers under explicit version
prefixes so a client can pin one::

    /v1/api/...   deprecated — responses carry Deprecation/Sunset headers
    /v2/api/...   current

``routes.py`` mounts these onto the root app.  They are real ASGI sub-apps, so
FastAPI does not merge them into the root OpenAPI schema; each serves its own
interactive docs at ``/v1/docs`` and ``/v2/docs``.

They still inherit the root middleware stack (CSRF, rate limiting, security
headers, audit trail) because Starlette middleware wraps mounted apps too.
Endpoint authentication is per-route, so the version prefix cannot bypass it.
"""
from __future__ import annotations

from fastapi import FastAPI

from src.api.routers.admin import admin_router
from src.api.routers.ai import ai_router
from src.api.routers.alerts import alerts_router
from src.api.routers.auth import auth_router
from src.api.routers.hunting import hunt_router
from src.api.routers.intelligence import int_router
from src.api.routers.monitoring import monitoring_router
from src.api.routers.network import network_router
from src.api.routers.power import power_router
from src.api.routers.reports import reports_router
from src.api.routers.security import security_router
from src.api.routers.system import system_router
from src.api.routers.websockets import ws_router

CURRENT_API_VERSION = "2.0"
DEPRECATED_API_VERSION = "1.0"

#: Announced end-of-life for v1. Update this constant and the migration guide
#: to move the date.
V1_SUNSET_DATE = "2027-06-30"

_ROUTERS = (
    auth_router,
    alerts_router,
    network_router,
    ai_router,
    admin_router,
    reports_router,
    security_router,
    ws_router,
    system_router,
    int_router,
    hunt_router,
    power_router,
    monitoring_router,
)


def _versioned_app(version: str, *, deprecated: bool) -> FastAPI:
    """Build a sub-app that serves every router under a single API version."""
    return FastAPI(
        title=f"SOC with AI — API v{version}",
        version=version,
        deprecated=deprecated,
        description=(
            f"Version {version} of the SOC API."
            + (" Deprecated — migrate to /v2." if deprecated else "")
        ),
    )


def _register_routers(sub_app: FastAPI) -> FastAPI:
    for router in _ROUTERS:
        sub_app.include_router(router)
    return sub_app


v1_app = _register_routers(_versioned_app(DEPRECATED_API_VERSION, deprecated=True))
v2_app = _register_routers(_versioned_app(CURRENT_API_VERSION, deprecated=False))
