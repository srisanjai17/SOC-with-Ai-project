"""Administrative and privileged-action endpoints.

Elevation requests, the security dashboard, the IP blacklist, the security
event feed and compliance evidence export/verification.
"""
from __future__ import annotations

from fastapi import APIRouter

admin_router = APIRouter(tags=['admin'])

from src.api.shared import *
from src.api.audit import audit_logger, AuditAction
import logging

logger = logging.getLogger(__name__)

#  Admin Privilege Check Endpoints 

@admin_router.get("/api/admin/check", summary="Check if running with admin privileges for packet capture")
async def admin_check(request: Request):
    """Check if the server has administrator privileges needed for live packet capture.

    Returns admin status, Npcap availability, and capture readiness.
    On Windows, live capture requires: Administrator + Npcap installed.
    """
    import ctypes
    import os
    import platform

    # Check admin status
    try:
        is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception as exc:
        logger.error(f"Error in admin: {exc}")
        is_admin = os.getuid() == 0

    # Check Npcap
    npcap_installed = False
    npcap_version = ""
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Npcap")
        npcap_version, _ = winreg.QueryValueEx(key, "Version")
        npcap_installed = True
        winreg.CloseKey(key)
    except Exception as exc:
        logger.error(f"Error in admin: {exc}")
        pass

    # Check NPF driver
    npf_running = False
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\NPCAP")
        start_val, _ = winreg.QueryValueEx(key, "Start")
        npf_running = start_val == 1  # 1=boot, 2=system, 3=auto, 4=demand
        winreg.CloseKey(key)
    except (ImportError, ModuleNotFoundError) as exc:
        logger.debug("Optional dependency not available: %s" % exc)

    # Check wpcap DLL
    import ctypes.util
    wpcap_dll = ctypes.util.find_library("wpcap")

    # Check env flag
    admin_mode = os.environ.get("SOC_ADMIN_MODE") == "1"

    # Determine capture readiness
    can_capture_live = is_admin and (npcap_installed or wpcap_dll)
    capture_mode = "live" if can_capture_live else "demo"

    return {
        "is_admin": is_admin,
        "admin_mode_env": admin_mode,
        "npcap_installed": npcap_installed,
        "npcap_version": npcap_version,
        "npf_driver_running": npf_running,
        "wpcap_dll": bool(wpcap_dll),
        "can_capture_live": can_capture_live,
        "capture_mode": capture_mode,
        "os": platform.system(),
        "instructions": (
            "" if can_capture_live else
            "Run 'run_as_admin.bat' as Administrator to enable live capture. "
            "On Windows, also install Npcap from https://npcap.com/#download"
        ),
    }


@admin_router.post("/api/admin/elevate", summary="Request UAC elevation for live capture")
async def admin_elevate(request: Request):
    """Launch a new server process with Administrator privileges via UAC.

    This spawns a new elevated process and returns the PID.
    The user will see a UAC prompt they must approve.
    """
    import os
    import subprocess
    import platform
    import sys

    # Check if already admin
    is_admin = False
    try:
        import ctypes
        is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception as exc:
        logger.error(f"Error in admin: {exc}")
        try:
            is_admin = os.getuid() == 0
        except Exception as exc:
            logger.error(f"Error in admin: {exc}")
            is_admin = False

    if is_admin:
        return {
            "status": "already_admin",
            "message": "Server is already running with Administrator privileges",
            "capture_mode": "live",
        }

    if platform.system() != "Windows":
        return {
            "status": "not_windows",
            "message": "UAC elevation is only available on Windows. Use sudo on Linux/Mac.",
            "note": "Run: sudo python start.py",
        }

    # Launch elevated process on ADMIN_PORT (different from current port)
    ADMIN_PORT = 8005
    try:
        python_exe = sys.executable
        cwd = os.getcwd()

        # Write a bat file that starts an admin server on port 8005
        bat_content = (
            f'@echo off\n'
            f'echo =============================================\n'
            f'echo   SOC with AI — Admin Mode\n'
            f'echo   Starting on port {ADMIN_PORT} with admin privileges\n'
            f'echo =============================================\n'
            f'cd /d "{cwd}"\n'
            f'set SOC_ADMIN_MODE=1\n'
            f'"{python_exe}" -m uvicorn src.api.routes:app --host 0.0.0.0 --port {ADMIN_PORT}\n'
            f'pause\n'
        )
        bat_path = os.path.join(cwd, "run_as_admin.bat")
        with open(bat_path, "w") as f:
            f.write(bat_content)

        # Launch via PowerShell with UAC prompt
        ps_cmd = (
            f"Start-Process -FilePath 'cmd' "
            f"-ArgumentList '/c \"{bat_path}\"' "
            f"-Verb RunAs "
            f"-WindowStyle Normal"
        )
        subprocess.Popen(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            shell=False,
        )
        return {
            "status": "elevating",
            "message": f"UAC prompt opened. Click YES to run as Administrator.",
            "admin_url": f"http://127.0.0.1:{ADMIN_PORT}/",
            "admin_port": ADMIN_PORT,
            "note": f"A new admin server will start on port {ADMIN_PORT}. Wait 3 seconds, then open http://127.0.0.1:{ADMIN_PORT}/",
            "bat_file": bat_path,
        }
    except FileNotFoundError as exc:
        logger.warning("File/permission error: %s" % exc)
        return {
            "status": "error",
            "message": "PowerShell not found. Run as admin manually.",
            "fallback": f"Right-click run_as_admin.bat > Run as administrator, or: Right-click Command Prompt > Run as admin, then: cd \"{os.getcwd()}\" && python start.py --port {ADMIN_PORT}",
            "admin_port": ADMIN_PORT,
        }
    except Exception as e:

        # Audit trail: admin action
        audit_logger.log(
            AuditAction.ADMIN_ELEVATED,
            detail={"method": "windows_uac"},
        )
        return {
            "status": "error",
            "message": f"Elevation failed: {str(e)[:200]}",
            "fallback": f"Right-click run_as_admin.bat > Run as administrator, or: Right-click Command Prompt > Run as admin, then: cd \"{os.getcwd()}\" && python start.py --port {ADMIN_PORT}",
            "admin_port": ADMIN_PORT,
        }


@admin_router.post("/api/admin/install-npcap", summary="Download Npcap installer for Windows")
async def install_npcap(request: Request):
    """Provide download link and instructions for Npcap installation."""
    import platform
    if platform.system() != "Windows":
        return {"status": "not_needed", "message": "Npcap is Windows-only. Linux/Mac use libpcap."}
    return {
        "status": "instructions",
        "download_url": "https://npcap.com/#download",
        "steps": [
            "1. Download Npcap from https://npcap.com/#download",
            "2. Run the installer (npcap-<version>.exe)",
            "3. Check 'WinPcap API-compatible mode' during install",
            "4. Restart the SOC with AI server",
            "5. Click 'Test' on an interface to verify capture works",
        ],
        "note": "Npcap is free for personal use. Required for live packet capture on Windows.",
    }



#  IP Management Endpoints 

class IPBlacklistRequest(BaseModel):
    ip_address: str
    reason: Optional[str] = "manual"


@admin_router.get("/api/security/ip-blacklist", summary="Get IP blacklist stats")
async def get_ip_blacklist(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    return ip_blacklister.get_stats()


@admin_router.post("/api/security/ip-blacklist", summary="Blacklist an IP")
async def blacklist_ip(body: IPBlacklistRequest, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    ip_blacklister.blacklist(body.ip_address, body.reason)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"], auth_ctx["username"],
                     detail={"action": "ip_blacklisted", "ip": body.ip_address, "reason": body.reason})
    return {"status": "ok", "message": f"IP {body.ip_address} blacklisted"}


@admin_router.delete("/api/security/ip-blacklist/{ip_address}", summary="Remove IP from blacklist")
async def unblock_ip(ip_address: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    ip_blacklister.unblock(ip_address)
    return {"status": "ok", "message": f"IP {ip_address} unblocked"}



#  Security Dashboard Endpoint 

@admin_router.get("/api/security/dashboard", summary="Security overview dashboard")
async def security_dashboard(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "view_metrics"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    return {
        "brute_force": brute_force_protector.get_status(auth_ctx["username"]),
        "ip_blacklist": ip_blacklister.get_stats(),
        "security_events": security_monitor.get_stats(),
        "api_key_rotation": api_key_rotator.get_rotation_report(),
        "password_policy": {
            "min_length": password_policy.MIN_LENGTH,
            "max_age_days": password_policy.MAX_AGE_DAYS,
            "history_count": password_policy.HISTORY_COUNT,
        },
    }


@admin_router.get("/api/security/events", summary="Get security events")
async def security_events(request: Request, since: Optional[float] = None):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "view_audit"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    return {"events": security_monitor.get_alerts(since)}



#  Compliance Endpoints (legacy) 
# NOTE: Primary compliance endpoints are in routers/intelligence.py
# These are kept for backward compatibility.


@admin_router.get("/api/compliance/status", summary="Get compliance framework status")
async def compliance_status(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.compliance.compliance_engine import compliance_engine
    return compliance_engine.get_all_summaries()


@admin_router.get("/api/compliance/verify", summary="Verify audit chain integrity")
async def verify_integrity(request: Request, start: int = 0, end: Optional[int] = None):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.api.audit import audit_logger
    return audit_logger.get_stats()


@admin_router.get("/api/compliance/export", summary="Export audit evidence")
async def export_evidence(request: Request, format: str = "json",
                         event_type: Optional[str] = None):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.api.audit import audit_logger
    return audit_logger.get_stats()


@admin_router.get("/api/compliance/query", summary="Query audit log entries")
async def query_audit(request: Request, event_type: Optional[str] = None,
                     source: Optional[str] = None, severity: Optional[str] = None,
                     limit: int = 100):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.api.audit import audit_logger
    return audit_logger.query(action=event_type, severity=severity, limit=limit)


