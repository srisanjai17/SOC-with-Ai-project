"""System monitoring, metrics, and utility endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
import time
import os
import json
import logging
import threading
from datetime import datetime
from typing import Optional

from src.api.shared import (
    app, auth_manager, _server_start_time, _latest_results, logger,
)
from src.api.audit import audit_logger, AuditAction

system_router = APIRouter(tags=['system'])

#  Notification Center 
class NotificationCenter:
    """In-memory notification center with persistence."""
    
    def __init__(self, max_notifications: int = 500):
        self._notifications = []
        self._lock = threading.Lock()
        self._max = max_notifications
        self._unread = 0
        self._load()
    
    def _load(self):
        """Load notifications from disk."""
        try:
            path = os.path.join("data", "notifications.json")
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self._notifications = data.get("notifications", [])[-self._max:]
                    self._unread = data.get("unread", 0)
        except Exception as exc:
            logger.debug("Could not load notifications: %s" % exc)
    
    def _save(self):
        """Persist notifications to disk."""
        try:
            os.makedirs("data", exist_ok=True)
            path = os.path.join("data", "notifications.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump({
                    "notifications": self._notifications[-self._max:],
                    "unread": self._unread,
                }, f, default=str, indent=2)
        except Exception as exc:
            logger.debug("Could not save notifications: %s" % exc)
    
    def add(self, title: str, message: str, level: str = "info", category: str = "system"):
        """Add a new notification."""
        with self._lock:
            notif = {
                "id": f"notif_{int(time.time()*1000)}_{len(self._notifications)}",
                "title": title,
                "message": message,
                "level": level,  # info, warning, critical, success
                "category": category,  # system, alert, capture, ai, user
                "timestamp": time.time(),
                "timestamp_human": datetime.fromtimestamp(time.time()).strftime("%Y-%m-%d %H:%M:%S"),
                "read": False,
            }
            self._notifications.append(notif)
            self._unread += 1
            if len(self._notifications) > self._max:
                self._notifications = self._notifications[-self._max:]
            self._save()
            return notif
    
    def get_all(self, limit: int = 50, category: Optional[str] = None, unread_only: bool = False):
        """Get notifications with optional filtering."""
        with self._lock:
            items = self._notifications.copy()
            if category:
                items = [n for n in items if n["category"] == category]
            if unread_only:
                items = [n for n in items if not n["read"]]
            return {
                "notifications": items[-limit:][::-1],
                "total": len(items),
                "unread": self._unread,
            }
    
    def mark_read(self, notification_id: Optional[str] = None):
        """Mark notification(s) as read."""
        with self._lock:
            if notification_id:
                for n in self._notifications:
                    if n["id"] == notification_id and not n["read"]:
                        n["read"] = True
                        self._unread = max(0, self._unread - 1)
            else:
                for n in self._notifications:
                    n["read"] = True
                self._unread = 0
            self._save()
            return {"status": "ok", "unread": self._unread}
    
    def clear(self):
        """Clear all notifications."""
        with self._lock:
            self._notifications.clear()
            self._unread = 0
            self._save()
            return {"status": "cleared"}


notification_center = NotificationCenter()


#  System Metrics Endpoint 
@system_router.get("/api/system/metrics", summary="Real-time system metrics (CPU, memory, disk, network)")
async def system_metrics(request: Request):
    """Return real-time system metrics for the dashboard charts."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    try:
        import psutil
        cpu_percent = psutil.cpu_percent(interval=0.1)
        memory = psutil.virtual_memory()
        disk = psutil.disk_usage("/")
        net = psutil.net_io_counters()
        uptime = time.time() - _server_start_time
        
        # Process count
        proc_count = len(psutil.pids())
        
        # Load average (Unix only)
        load_avg = None
        try:
            load_avg = os.getloadavg()
        except (OSError, AttributeError):
            pass
        
        return {
            "cpu": {
                "percent": cpu_percent,
                "count": psutil.cpu_count(),
                "freq": psutil.cpu_freq()._asdict() if psutil.cpu_freq() else None,
            },
            "memory": {
                "total_mb": round(memory.total / 1024 / 1024, 1),
                "used_mb": round(memory.used / 1024 / 1024, 1),
                "available_mb": round(memory.available / 1024 / 1024, 1),
                "percent": memory.percent,
            },
            "disk": {
                "total_gb": round(disk.total / 1024 / 1024 / 1024, 1),
                "used_gb": round(disk.used / 1024 / 1024 / 1024, 1),
                "free_gb": round(disk.free / 1024 / 1024 / 1024, 1),
                "percent": round(disk.percent, 1),
            },
            "network": {
                "bytes_sent": net.bytes_sent,
                "bytes_recv": net.bytes_recv,
                "packets_sent": net.packets_sent,
                "packets_recv": net.packets_recv,
                "errin": net.errin,
                "errout": net.errout,
            },
            "system": {
                "uptime_seconds": int(uptime),
                "uptime_human": _format_uptime(uptime),
                "process_count": proc_count,
                "load_average": list(load_avg) if load_avg else None,
                "timestamp": time.time(),
            },
            "server": {
                "version": "3.0.0",
                "port": 8010,
                "capture_mode": "demo",
                "admin_mode": os.environ.get("SOC_ADMIN_MODE") is not None,
            },
        }
    except ImportError as exc:
        logger.debug("psutil not available: %s" % exc)
        return {
            "error": "psutil not installed",
            "hint": "pip install psutil",
        }
    except Exception as exc:
        logger.error("System metrics error: %s" % exc)
        return {"error": str(exc)}


def _format_uptime(seconds: float) -> str:
    """Format seconds into human-readable uptime."""
    days = int(seconds // 86400)
    hours = int((seconds % 86400) // 3600)
    minutes = int((seconds % 3600) // 60)
    secs = int(seconds % 60)
    parts = []
    if days > 0:
        parts.append(f"{days}d")
    if hours > 0:
        parts.append(f"{hours}h")
    if minutes > 0:
        parts.append(f"{minutes}m")
    parts.append(f"{secs}s")
    return " ".join(parts)


#  System Health Endpoint 
@system_router.get("/api/system/health", summary="Detailed system health check")
async def system_health(request: Request):
    """Comprehensive health check with component status."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    components = []
    
    # Check database
    try:
        from src.db.database import db
        db.init()
        components.append({"name": "database", "status": "healthy", "type": "sqlite"})
    except Exception as exc:
        components.append({"name": "database", "status": "unhealthy", "error": str(exc)})
    
    # Check AI models
    try:
        from src.ml.trainer import ModelTrainer
        trainer = ModelTrainer()
        models_status = trainer.get_model_status() if hasattr(trainer, 'get_model_status') else {}
        components.append({"name": "ai_models", "status": "healthy", "models": models_status})
    except Exception as exc:
        components.append({"name": "ai_models", "status": "degraded", "error": str(exc)})
    
    # Check packet engine
    try:
        from src.network.packet_engine import packet_engine
        components.append({"name": "packet_engine", "status": "healthy"})
    except Exception as exc:
        components.append({"name": "packet_engine", "status": "unavailable", "error": str(exc)})
    
    # Check report scheduler
    try:
        from src.engine.report_scheduler import report_scheduler
        sched_status = report_scheduler.get_status()
        components.append({"name": "report_scheduler", "status": "healthy" if sched_status.get("running") else "stopped"})
    except Exception as exc:
        components.append({"name": "report_scheduler", "status": "unavailable", "error": str(exc)})
    
    # Check WebSocket manager
    try:
        from src.api.ws_manager import ws_manager
        ws_count = ws_manager.get_connection_count() if hasattr(ws_manager, 'get_connection_count') else 0
        components.append({"name": "websocket", "status": "healthy", "connections": ws_count})
    except Exception as exc:
        components.append({"name": "websocket", "status": "unavailable", "error": str(exc)})
    
    healthy = sum(1 for c in components if c["status"] == "healthy")
    total = len(components)
    
    return {
        "overall": "healthy" if healthy == total else "degraded" if healthy > 0 else "unhealthy",
        "components": components,
        "summary": f"{healthy}/{total} components healthy",
        "uptime": _format_uptime(time.time() - _server_start_time),
        "timestamp": time.time(),
    }


#  Command Palette Endpoints 
@system_router.get("/api/system/commands", summary="Get available commands for command palette")
async def get_commands(request: Request):
    """Return all available commands for the Ctrl+K command palette."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    role = auth_ctx.get("role", "viewer")
    
    commands = [
        # Navigation
        {"id": "nav_dashboard", "label": "Go to Dashboard", "category": "Navigation", "shortcut": "G D", "action": "scrollTo", "target": "top"},
        {"id": "nav_alerts", "label": "Go to SOC with AI Alerts", "category": "Navigation", "shortcut": "G A", "action": "scrollTo", "target": "alerts"},
        {"id": "nav_network", "label": "Go to Network Admin", "category": "Navigation", "shortcut": "G N", "action": "scrollTo", "target": "network"},
        {"id": "nav_topology", "label": "Go to Network Topology", "category": "Navigation", "shortcut": "G T", "action": "scrollTo", "target": "topology"},
        {"id": "nav_threats", "label": "Go to Threat Map", "category": "Navigation", "shortcut": "G M", "action": "scrollTo", "target": "threatmap"},
        {"id": "nav_models", "label": "Go to Model Performance", "category": "Navigation", "shortcut": "G P", "action": "scrollTo", "target": "models"},
        {"id": "nav_reports", "label": "Go to Reports", "category": "Navigation", "shortcut": "G R", "action": "scrollTo", "target": "reports"},
        
        # Actions
        {"id": "act_demo", "label": "Load Demo Alerts", "category": "Actions", "shortcut": "", "action": "loadDemo"},
        {"id": "act_10k", "label": "Load 10K Alerts", "category": "Actions", "shortcut": "", "action": "load10k"},
        {"id": "act_capture_demo", "label": "Start Demo Capture", "category": "Actions", "shortcut": "", "action": "startDemoCapture"},
        {"id": "act_capture_stop", "label": "Stop Capture", "category": "Actions", "shortcut": "", "action": "stopCapture"},
        {"id": "act_generate_report", "label": "Generate SOC Report", "category": "Actions", "shortcut": "", "action": "generateReport"},
        {"id": "act_export_pdf", "label": "Export Report as PDF", "category": "Actions", "shortcut": "", "action": "exportPDF"},
        {"id": "act_train_models", "label": "Train AI Models", "category": "Actions", "shortcut": "", "action": "trainModels"},
        {"id": "act_refresh", "label": "Refresh Dashboard", "category": "Actions", "shortcut": "Ctrl+R", "action": "refresh"},
        
        # Settings
        {"id": "set_theme", "label": "Toggle Dark/Light Theme", "category": "Settings", "shortcut": "Ctrl+T", "action": "toggleTheme"},
        {"id": "set_notifications", "label": "Toggle Notifications Panel", "category": "Settings", "shortcut": "Ctrl+N", "action": "toggleNotifications"},
        {"id": "set_fullscreen", "label": "Toggle Fullscreen", "category": "Settings", "shortcut": "F11", "action": "toggleFullscreen"},
        
        # Help
        {"id": "help_api", "label": "Open API Documentation", "category": "Help", "shortcut": "", "action": "openURL", "target": "/docs"},
        {"id": "help_shortcuts", "label": "Keyboard Shortcuts", "category": "Help", "shortcut": "?", "action": "showShortcuts"},
    ]
    
    # Add admin-only commands
    if role in ("admin", "analyst"):
        commands.extend([
            {"id": "admin_block", "label": "Block IP Address", "category": "Admin", "shortcut": "", "action": "blockIP"},
            {"id": "admin_isolate", "label": "Isolate Device", "category": "Admin", "shortcut": "", "action": "isolateDevice"},
            {"id": "admin_quarantine", "label": "Quarantine Device", "category": "Admin", "shortcut": "", "action": "quarantineDevice"},
            {"id": "admin_elevate", "label": "Request Admin Privileges", "category": "Admin", "shortcut": "", "action": "requestElevation"},
        ])
    
    if role == "admin":
        commands.extend([
            {"id": "admin_users", "label": "Manage Users", "category": "Admin", "shortcut": "", "action": "manageUsers"},
            {"id": "admin_audit", "label": "View Audit Log", "category": "Admin", "shortcut": "", "action": "viewAudit"},
            {"id": "admin_config", "label": "System Configuration", "category": "Admin", "shortcut": "", "action": "systemConfig"},
        ])
    
    return {"commands": commands, "total": len(commands)}


#  Notification Endpoints 
@system_router.get("/api/notifications", summary="Get notifications")
async def get_notifications(request: Request, limit: int = 50, category: Optional[str] = None, unread_only: bool = False):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return notification_center.get_all(limit=limit, category=category, unread_only=unread_only)


@system_router.post("/api/notifications/read", summary="Mark notifications as read")
async def mark_notifications_read(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    notification_id = body.get("notification_id")
    return notification_center.mark_read(notification_id)


@system_router.post("/api/notifications/clear", summary="Clear all notifications")
async def clear_notifications(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return notification_center.clear()


#  Session Management 
@system_router.get("/api/sessions", summary="Get active sessions")
async def get_sessions(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "admin"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    return auth_manager.get_active_sessions() if hasattr(auth_manager, 'get_active_sessions') else {"sessions": []}


@system_router.get("/api/sessions/me", summary="Get current session info")
async def get_my_session(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {
        "user_id": auth_ctx.get("user_id"),
        "username": auth_ctx.get("username"),
        "role": auth_ctx.get("role"),
        "permissions": auth_ctx.get("permissions", []),
        "login_time": auth_ctx.get("login_time"),
    }


#  System Info 
@system_router.get("/api/system/info", summary="Get system information")
async def system_info(request: Request):
    """Return system information for the dashboard."""
    import platform
    return {
        "platform": platform.system(),
        "platform_release": platform.release(),
        "platform_version": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "python_version": platform.python_version(),
        "hostname": platform.node(),
        "server_version": "3.0.0",
        "features": {
            "ai_models": True,
            "packet_capture": True,
            "file_scanning": True,
            "soar_playbooks": True,
            "threat_map": True,
            "report_generation": True,
            "websocket_streaming": True,
            "rbac": True,
            "csrf_protection": True,
            "audit_logging": True,
            "command_palette": True,
            "notification_center": True,
            "dark_light_theme": True,
        },
    }


#  Theme Management 
@system_router.get("/api/system/theme", summary="Get user theme preference")
async def get_theme(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return {"theme": "dark"}  # Default
    # In a real system, this would be stored per-user
    return {"theme": "dark", "user_id": auth_ctx.get("user_id")}


@system_router.post("/api/system/theme", summary="Set user theme preference")
async def set_theme(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    theme = body.get("theme", "dark")
    if theme not in ("dark", "light", "auto"):
        return JSONResponse({"error": "Invalid theme. Use: dark, light, auto"}, status_code=400)
    return {"theme": theme, "status": "saved"}


#  Keyboard Shortcuts 
@system_router.get("/api/system/shortcuts", summary="Get keyboard shortcuts")
async def get_shortcuts(request: Request):
    return {
        "shortcuts": [
            {"keys": ["Ctrl", "K"], "action": "Open command palette", "category": "General"},
            {"keys": ["Ctrl", "R"], "action": "Refresh dashboard", "category": "General"},
            {"keys": ["Ctrl", "T"], "action": "Toggle theme", "category": "General"},
            {"keys": ["Ctrl", "N"], "action": "Toggle notifications", "category": "General"},
            {"keys": ["F11"], "action": "Toggle fullscreen", "category": "General"},
            {"keys": ["?"], "action": "Show shortcuts", "category": "General"},
            {"keys": ["Esc"], "action": "Close modals/panels", "category": "General"},
            {"keys": ["G", "D"], "action": "Go to Dashboard", "category": "Navigation"},
            {"keys": ["G", "A"], "action": "Go to Alerts", "category": "Navigation"},
            {"keys": ["G", "N"], "action": "Go to Network", "category": "Navigation"},
            {"keys": ["G", "T"], "action": "Go to Topology", "category": "Navigation"},
            {"keys": ["G", "M"], "action": "Go to Threat Map", "category": "Navigation"},
            {"keys": ["G", "P"], "action": "Go to Models", "category": "Navigation"},
            {"keys": ["G", "R"], "action": "Go to Reports", "category": "Navigation"},
            {"keys": ["1-9"], "action": "Quick filter severity", "category": "Alerts"},
            {"keys": ["/"], "action": "Focus search", "category": "Alerts"},
            {"keys": ["B"], "action": "Block selected IP", "category": "Actions"},
            {"keys": ["I"], "action": "Isolate selected device", "category": "Actions"},
            {"keys": ["Q"], "action": "Quarantine selected device", "category": "Actions"},
        ]
    }
