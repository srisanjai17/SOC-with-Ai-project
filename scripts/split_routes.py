#!/usr/bin/env python3
"""Split routes.py into separate FastAPI router files.

Strategy:
1. Read the original routes.py
2. Create src/api/shared.py with all imports, singletons, middleware, and app config
3. Create src/api/routers/ with one file per domain (auth, alerts, network, etc.)
4. Create a new thin routes.py that creates the app and includes all routers
"""

import re
import shutil
import sys
from pathlib import Path

ROUTES = Path("src/api/routes.py")
ROUTER_DIR = Path("src/api/routers")
SHARED = Path("src/api/shared.py")

#  Section → Router Mapping 
# Each router gets: filename, APIRouter var name, and the section
# comment keywords that belong to it.
ROUTERS = {
    "auth": {
        "var": "auth_router",
        "tags": ["auth"],
        "sections": [
            "Authentication Endpoints",
            "Two-Factor Authentication Endpoints",
            "Password Management Endpoints",
        ],
    },
    "alerts": {
        "var": "alerts_router",
        "tags": ["alerts"],
        "sections": [
            "Incident Playbook Engine",
            "Search Endpoints",
            "Workflow / Playbook",
        ],
    },
    "network": {
        "var": "network_router",
        "tags": ["network"],
        "sections": [
            "Real-Time Network Monitoring",
            "Live Log Watcher",
            "Network Interface Detection",
            "Network Position Detection",
            "Capture Onboarding Wizard",
            "Real-Time Live Capture",
            "Network Response History",
            "Self-Defense Loop",
            "Threat Heatmap",
            "Network Forensics",
            "Self-Defending Pipeline",
            "Attack Simulation",
            "File Transfer Scanning",
            "Rate Limiting Endpoints",
            "Full Pipeline End-to-End",
            "Inline Sensor",
            "Network Behavior Analysis",
            "Auto-Isolation Rules",
            "Network Monitoring Endpoints",
            "Network Watchdog",
            "Lateral Movement Detection",
            "Network Sensor",
            "Firewall Rule Automation",
            "Auto-Isolation Endpoints",
        ],
    },
    "ai": {
        "var": "ai_router",
        "tags": ["ai"],
        "sections": [
            "Adapter Configuration",
            "Model Performance Monitoring",
            "Model Training",
            "Deep Learning Traffic Classifier",
            "AI Model Status Dashboard",
            "Model Drift Detection",
            "Phishing Detection",
            "NLP Phishing URL Analysis",
            "Behavioral Analysis Endpoints",
            "Adaptive Learning",
            "File Scanner Endpoints",
        ],
    },
    "admin": {
        "var": "admin_router",
        "tags": ["admin"],
        "sections": [
            "Admin Privilege Check",
            "Security Dashboard Endpoint",
            "IP Management Endpoints",
            "Compliance & Audit",
        ],
    },
    "reports": {
        "var": "reports_router",
        "tags": ["reports"],
        "sections": [
            "Analytics Endpoints",
            "Report Generation",
            "SOC Comprehensive Report",
            "Report Scheduler",
            "Audit Logging Endpoints",
            "Log Parser Endpoints",
        ],
    },
    "security": {
        "var": "security_router",
        "tags": ["security"],
        "sections": [
            "SOAR Playbook Automation",
            "Threat Hunting Query",
            "Kill Chain Timeline",
            "Kill Chain Simulator",
            "Incident Responder",
            "Dashboard Widget",
            "Threat Intelligence Endpoints",
            "Threat Intelligence Feed",
            "Persistent Database",
        ],
    },
    "websockets": {
        "var": "ws_router",
        "tags": ["websockets"],
        "sections": [
            "WebSocket Real-Time Streaming",
            "Webhook Notification",
        ],
    },
}


def find_section_boundaries(content: str) -> list[tuple[int, str]]:
    """Find all '#  Section Name ' boundaries with line numbers."""
    boundaries = []
    for i, line in enumerate(content.split("\n")):
        m = re.match(r"^#  (.+?) ", line)
        if m:
            boundaries.append((i, m.group(1).strip()))
    return boundaries


def classify_section(name: str) -> str | None:
    """Return the router key for a section name."""
    for key, info in ROUTERS.items():
        for pattern in info["sections"]:
            if pattern.lower() in name.lower():
                return key
    return None


def main():
    if not ROUTES.exists():
        print(f"ERROR: {ROUTES} not found")
        sys.exit(1)

    content = ROUTES.read_text(encoding="utf-8")
    lines = content.split("\n")
    total = len(lines)
    print(f"Read {ROUTES}: {total} lines")

    #  Find section boundaries 
    boundaries = find_section_boundaries(content)
    print(f"Found {len(boundaries)} section headers")

    #  Find header end (first @app decorator) 
    header_end = 0
    for i, line in enumerate(lines):
        if line.startswith("@app.") or line.startswith("@websocket"):
            header_end = i
            break
    if not header_end:
        header_end = total
    print(f"Header: lines 1-{header_end}")

    #  Find startup event 
    startup_start = None
    startup_end = None
    for i, line in enumerate(lines):
        if '@app.on_event("startup")' in line or "@app.on_event('startup')" in line:
            startup_start = i
        elif startup_start is not None and i > startup_start:
            # Find the end: next @app decorator or section header
            if (line.startswith("@app.") and "on_event" not in line) or re.match(r"^#  ", line):
                startup_end = i
                break
    if startup_end is None:
        startup_end = total
    print(f"Startup event: lines {startup_start}-{startup_end}")

    #  Backup original 
    backup = ROUTES.with_suffix(".py.bak")
    if not backup.exists():
        shutil.copy2(ROUTES, backup)
        print(f"Backed up to {backup}")

    #  Create routers directory 
    ROUTER_DIR.mkdir(parents=True, exist_ok=True)
    (ROUTER_DIR / "__init__.py").write_text(
        '"""Auto-generated FastAPI routers."""\n', encoding="utf-8"
    )

    #  Classify sections into routers 
    classified = {}  # key -> [(line_no, section_name)]
    unclassified = []

    for line_no, name in boundaries:
        key = classify_section(name)
        if key:
            classified.setdefault(key, []).append((line_no, name))
        else:
            unclassified.append((line_no, name))

    # Print classification
    for key, secs in sorted(classified.items()):
        print(f"\n  {key}.py ({len(secs)} sections):")
        for ln, name in secs:
            print(f"    L{ln}: {name}")

    if unclassified:
        print(f"\n  UNCLASSIFIED ({len(unclassified)}):")
        for ln, name in unclassified:
            print(f"    L{ln}: {name}")

    #  For each section range, extract code and write router 
    # Section ranges: from one boundary to the next boundary
    section_ranges = []
    for idx, (line_no, name) in enumerate(boundaries):
        if idx + 1 < len(boundaries):
            end = boundaries[idx + 1][0]
        else:
            end = total
        section_ranges.append((line_no, end, name))

    #  Create shared.py 
    # shared.py contains: all imports, singleton creation, app creation,
    # middleware setup, startup event, dashboard route
    print("\nCreating shared.py...")
    shared_lines = [
        '"""',
        "Shared dependencies for all routers.",
        "Import singletons, middleware config, and app from here.",
        '"""',
        "from __future__ import annotations",
        "",
        "from fastapi import FastAPI",
        "from fastapi.staticfiles import StaticFiles",
        "from fastapi.templating import Jinja2Templates",
        "from pathlib import Path",
        "",
        "#  Re-export all imports from original routes.py ",
        "# (each router imports what it needs from here)",
        "",
        "# Common stdlib",
        "import json",
        "import logging",
        "import os",
        "import random",
        "import time",
        "from datetime import datetime, timezone",
        "from typing import Optional",
        "",
        "# FastAPI extras",
        "from fastapi import Request, WebSocket, WebSocketDisconnect",
        "from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse",
        "from pydantic import BaseModel, Field",
        "",
        "# Project modules - same imports as original routes.py",
        "from src.engine.aggregator import TriageAggregator",
        "from src.models import Alert",
        "from src.integration.splunk import SplunkAdapter",
        "from src.integration.elk import ELKAdapter",
        "from src.integration.xsoar import CortexXSOARAdapter",
        "from src.integration.config_manager import AdapterConfigManager",
        "from src.api.security import (",
        "    InputValidator, SecurityHeadersMiddleware, RateLimitMiddleware,",
        "    RequestSizeMiddleware, safe_error_response, ws_rate_limiter,",
        "    CORSSecurityMiddleware, RequestIDMiddleware, AuditTrailMiddleware,",
        ")",
        "from src.api.auth import auth_manager, Role, PERMISSIONS",
        "from src.api.audit import audit_logger, AuditAction",
        "from src.api.hardening import (",
        "    brute_force_protector, totp_manager, ip_blacklister,",
        "    password_policy, api_key_rotator, security_monitor,",
        ")",
        "from src.engine.analytics import soc_analytics",
        "from src.engine.report_generator import report_generator",
        "from src.engine.soc_reports import soc_report_engine",
        "from src.engine.report_scheduler import report_scheduler",
        "from src.engine.threat_intel import threat_intel, threat_feed_manager",
        "from src.network.packet_engine import packet_engine",
        "from src.network.response_engine import response_engine",
        "from src.network.self_defense import self_defense",
        "from src.network.auto_isolation import auto_isolation",
        "from src.network.heatmap import threat_heatmap",
        "from src.network.forensics import network_forensics",
        "from src.network.pipeline import attack_pipeline",
        "from src.network.simulator import attack_simulator",
        "from src.network.log_parser import log_parser, LogFormat",
        "from src.network.phishing_detector import phishing_detector",
        "from src.network.behavior_analyzer import behavior_analyzer",
        "from src.engine.search import search_engine",
        "from src.engine.workflow import workflow_engine",
        "from src.ml.trainer import ModelTrainer",
        "from src.db.database import db",
        "from src.db.message_queue import message_queue",
        "from src.api.ws_manager import ws_manager",
        "",
        "#  Logging ",
        "logger = logging.getLogger(__name__)",
        "",
        "#  Singleton instances ",
        "model_trainer = ModelTrainer()",
        "aggregator = TriageAggregator()",
        "",
        "# Adapter config manager + registered integration adapters",
        "adapter_config_manager = AdapterConfigManager()",
        "adapter_config_manager.initialize_adapters()",
        "splunk = adapter_config_manager.get_adapter(\"splunk\")",
        "elk = adapter_config_manager.get_adapter(\"elk\")",
        "xsoar = adapter_config_manager.get_adapter(\"xsoar\")",
        "aggregator.register_integration(splunk)",
        "aggregator.register_integration(elk)",
        "aggregator.register_integration(xsoar)",
        "",
        "#  Shared state ",
        "_latest_results: dict = {\"results\": [], \"summary\": {}}",
        "_models_trained = False",
        "_latest_alerts: dict[str, Alert] = {}",
        "",
        "#  Startup timestamp ",
        "_server_start_time = time.time()",
        "",
        "#  Templates ",
        "TEMPLATE_DIR = Path(__file__).parent.parent / \"templates\"",
        "STATIC_DIR = Path(__file__).parent.parent / \"static\"",
    ]

    #  Create app and middleware 
    shared_lines += [
        "",
        "#  FastAPI App ",
        "app = FastAPI(",
        "    title=\"SOC with AI\",",
        "    description=\"ML-Powered SOC Intelligence Platform\",",
        "    version=\"2.1.0\",",
        ")",
        "",
        "from starlette.middleware.gzip import GZipMiddleware",
        "app.add_middleware(GZipMiddleware, minimum_size=500, compresslevel=6)",
        "app.add_middleware(AuditTrailMiddleware)",
        "app.add_middleware(RequestIDMiddleware)",
        "app.add_middleware(CORSSecurityMiddleware)",
        "app.add_middleware(SecurityHeadersMiddleware)",
        "app.add_middleware(RateLimitMiddleware)",
        "app.add_middleware(RequestSizeMiddleware)",
        "",
        "templates = Jinja2Templates(directory=str(TEMPLATE_DIR))",
        "app.mount(\"/static\", StaticFiles(directory=str(STATIC_DIR)), name=\"static\")",
    ]

    shared_content = "\n".join(shared_lines) + "\n"

    # Add the startup event code from original
    if startup_start is not None:
        startup_code = "\n".join(lines[startup_start:startup_end])
        shared_content += "\n#  Startup Event \n" + startup_code + "\n"

    SHARED.write_text(shared_content, encoding="utf-8")
    print(f"Wrote {SHARED} ({len(shared_content.splitlines())} lines)")

    #  Create each router 
    for key, info in ROUTERS.items():
        if key not in classified:
            print(f"\nSkipping {key}.py (no sections)")
            continue

        secs = classified[key]
        var = info["var"]
        tags = info["tags"]

        router_lines = [
            f'"""Auto-generated router: {key}"""',
            "from __future__ import annotations",
            "",
            "from fastapi import APIRouter",
            "",
            f"{var} = APIRouter(tags={tags!r})",
            "",
        ]

        # Extract code for each section in this router
        for line_no, name in secs:
            # Find the section range
            for start, end, sname in section_ranges:
                if sname == name:
                    section_code = "\n".join(lines[start:end])
                    # Replace @app. with @router.
                    section_code = section_code.replace("@app.websocket(", f"@{var}.websocket(")
                    section_code = section_code.replace("@app.", f"@{var}.")
                    # Also replace @websocket with @var.websocket for any bare websocket decorators
                    section_code = section_code.replace("@websocket(", f"@{var}.websocket(")
                    router_lines.append(f"#  {name} ")
                    router_lines.append(section_code)
                    router_lines.append("")
                    break

        out_path = ROUTER_DIR / f"{key}.py"
        out_path.write_text("\n".join(router_lines), encoding="utf-8")
        line_count = len("\n".join(router_lines).split("\n"))
        print(f"Wrote {out_path} ({line_count} lines, {len(secs)} sections)")

    #  Create new thin routes.py 
    print("\nCreating new routes.py...")
    new_routes = [
        '"""',
        "SOC with AI — Route Registration Shell",
        "",
        "All endpoint logic lives in src/api/routers/*.py",
        "Shared dependencies live in src/api/shared.py",
        '"""',
        "from __future__ import annotations",
        "",
        "import os",
        "import time",
        "import json",
        "import logging",
        "",
        "from fastapi import Request",
        "from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse",
        "",
        "from src.api.shared import (",
        "    app, templates, auth_manager, aggregator, logger,",
        "    _server_start_time, _latest_results,",
        ")",
        "",
        "#  Import & Register Routers ",
        "from src.api.routers.auth import auth_router",
        "from src.api.routers.alerts import alerts_router",
        "from src.api.routers.network import network_router",
        "from src.api.routers.ai import ai_router",
        "from src.api.routers.admin import admin_router",
        "from src.api.routers.reports import reports_router",
        "from src.api.routers.security import security_router",
        "from src.api.routers.websockets import ws_router",
        "",
        "app.include_router(auth_router)",
        "app.include_router(alerts_router)",
        "app.include_router(network_router)",
        "app.include_router(ai_router)",
        "app.include_router(admin_router)",
        "app.include_router(reports_router)",
        "app.include_router(security_router)",
        "app.include_router(ws_router)",
        "",
        "",
        "#  Health Check ",
        "@app.get(\"/api/health\", summary=\"Health check endpoint\")",
        "async def health_check():",
        '    """Health check — returns 200 if server is alive."""',
        "    import psutil",
        "    try:",
        "        mem = psutil.virtual_memory()",
        "        uptime = time.time() - _server_start_time",
        "        return JSONResponse({",
        '            "status": "healthy",',
        '            "version": "2.1.0",',
        '            "uptime_seconds": int(uptime),',
        '            "memory_usage_mb": round(mem.used / 1024 / 1024, 1),',
        '            "memory_percent": mem.percent,',
        '            "endpoints": len([r for r in app.routes if hasattr(r, "methods")]),',
        '            "capture_mode": "live" if os.environ.get("SOC_ADMIN_MODE") else "demo",',
        "        })",
        "    except Exception as exc:",
        '        return JSONResponse({"status": "unhealthy", "error": str(exc)}, status_code=503)',
        "",
        "",
        "#  Dashboard ",
        "@app.get(\"/\", response_class=HTMLResponse, summary=\"Analyst dashboard\")",
        "async def dashboard(request: Request):",
        "    auth_ctx = auth_manager.authenticate_request(request)",
        "    if not auth_ctx:",
        '        return RedirectResponse(url="/login", status_code=302)',
        '    return templates.TemplateResponse("dashboard.html", {"request": request})',
        "",
        "",
        "@app.get(\"/login\", response_class=HTMLResponse, summary=\"Login page\")",
        "async def login_page(request: Request):",
        '    return templates.TemplateResponse("login.html", {"request": request})',
        "",
        "",
        "#  Graceful Shutdown ",
        "def save_persistent_state():",
        '    """Save in-memory state to disk on graceful shutdown."""',
        "    from pathlib import Path as _P",
        "    _P(\"data\").mkdir(exist_ok=True)",
        "    state = {\"saved_at\": time.time()}",
        "    try:",
        '        (_P("data") / "state_backup.json").write_text(json.dumps(state, default=str, indent=2))',
        "    except Exception:",
        "        pass",
    ]

    new_routes_content = "\n".join(new_routes) + "\n"

    # Verify compilation
    try:
        compile(new_routes_content, str(ROUTES), "exec")
        print("New routes.py compiles!")
    except SyntaxError as e:
        print(f"SYNTAX ERROR: {e}")
        sys.exit(1)

    ROUTES.write_text(new_routes_content, encoding="utf-8")
    print(f"Wrote {ROUTES} ({len(new_routes)} lines)")

    print("\n" + "=" * 60)
    print("  SPLIT COMPLETE")
    print("=" * 60)
    print(f"  Original: {total} lines → backed up to {backup}")
    print(f"  New routes.py: {len(new_routes)} lines (thin shell)")
    print(f"  shared.py: {len(shared_content.splitlines())} lines (all deps)")
    print(f"  Routers: {len(classified)} files in src/api/routers/")
    print("=" * 60)


if __name__ == "__main__":
    main()
