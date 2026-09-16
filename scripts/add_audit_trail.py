#!/usr/bin/env python3
"""Add audit trail logging to all admin action endpoints.

Finds endpoints that perform admin actions (block, quarantine, isolate, etc.)
and adds audit_logger.log() calls with timestamp, user, and reason.
"""

import re
from pathlib import Path

# Mapping: (file, function_name, audit_action, what_to_log)
AUDIT_ADDITIONS = [
    #  network.py: IP/Device blocking 
    ("network.py", "isolate_ip", "IP_ISOLATED",
     'detail={"ip": body.ip, "reason": body.reason}'),
    ("network.py", "quarantine_endpoint", "IP_QUARANTINED",
     'detail={"ip": body.ip, "reason": body.reason}'),
    ("network.py", "firewall_block", "IP_BLOCKED",
     'detail={"ip": body.ip, "reason": body.reason}'),
    ("network.py", "firewall_unblock", "IP_UNBLOCKED",
     'detail={"ip": body.ip}'),
    ("network.py", "firewall_quarantine", "IP_QUARANTINED",
     'detail={"ip": body.ip, "reason": body.reason}'),
    ("network.py", "block_ip_real", "IP_BLOCKED",
     'detail={"ip": body.ip, "reason": body.reason}'),
    ("network.py", "quarantine_ip_real", "IP_QUARANTINED",
     'detail={"ip": body.ip, "reason": body.reason}'),
    ("network.py", "isolate_ip_real", "IP_ISOLATED",
     'detail={"ip": body.ip, "reason": body.reason}'),
    ("network.py", "network_device_block", "DEVICE_BLOCKED",
     'detail={"ip": ip}'),
    ("network.py", "network_device_quarantine", "DEVICE_QUARANTINED",
     'detail={"ip": ip}'),
    ("network.py", "network_device_unblock", "DEVICE_UNBLOCKED",
     'detail={"ip": ip}'),
    ("network.py", "watchdog_block", "DEVICE_BLOCKED",
     'detail={"ip": ip}'),
    ("network.py", "watchdog_unblock", "DEVICE_UNBLOCKED",
     'detail={"ip": ip}'),
    ("network.py", "watchdog_quarantine", "DEVICE_QUARANTINED",
     'detail={"ip": ip}'),
    #  network.py: Capture & Monitoring 
    ("network.py", "start_capture", "CAPTURE_STARTED",
     'detail={"interface": body.interface}'),
    ("network.py", "stop_capture", "CAPTURE_STOPPED",
     'detail={}'),
    ("network.py", "capture_start", "CAPTURE_STARTED",
     'detail={"interface": interface or "auto"}'),
    ("network.py", "capture_stop", "CAPTURE_STOPPED",
     'detail={}'),
    ("network.py", "watchdog_start", "WATCHDOG_STARTED",
     'detail={"mode": mode}'),
    ("network.py", "watchdog_stop", "WATCHDOG_STOPPED",
     'detail={}'),
    ("network.py", "defense_start", "DEFENSE_STARTED",
     'detail={"mode": mode, "interval": interval}'),
    ("network.py", "defense_stop", "DEFENSE_STOPPED",
     'detail={}'),
    ("network.py", "sensor_start", "SENSOR_STARTED",
     'detail={"mode": mode}'),
    ("network.py", "sensor_stop", "SENSOR_STOPPED",
     'detail={}'),
    ("network.py", "network_scan_start", "NETWORK_SCAN_STARTED",
     'detail={"interval": interval}'),
    ("network.py", "network_scan_stop", "NETWORK_SCAN_STOPPED",
     'detail={}'),
    #  network.py: Firewall 
    ("network.py", "enable_real_firewall", "FIREWALL_ENABLED",
     'detail={}'),
    ("network.py", "firewall_rollback", "FIREWALL_ROLLBACK",
     'detail={}'),
    #  admin.py: Elevation 
    ("admin.py", "admin_elevate", "ADMIN_ELEVATED",
     'detail={"method": "windows_uac"}'),
    #  security.py: SOAR 
    ("security.py", "soar_execute_playbook", "PLAYBOOK_EXECUTED",
     'detail={"playbook_id": playbook_id}'),
    ("security.py", "soar_toggle_playbook", "PLAYBOOK_TOGGLED",
     'detail={"playbook_id": playbook_id}'),
    #  reports.py: Scheduler 
    ("reports.py", "scheduler_start", "SYSTEM_START",
     'detail={"component": "report_scheduler"}'),
    ("reports.py", "scheduler_stop", "SYSTEM_STOP",
     'detail={"component": "report_scheduler"}'),
]


def add_audit_logging(router_dir: Path):
    for filename, func_name, action, detail_expr in AUDIT_ADDITIONS:
        filepath = router_dir / filename
        if not filepath.exists():
            print(f"SKIP: {filename} not found")
            continue

        content = filepath.read_text(encoding="utf-8")

        # Check if audit_logger is already imported
        if "from src.api.audit import" not in content:
            # Add import after the schemas import
            import_line = "from src.api.audit import audit_logger, AuditAction"
            if "from src.api.schemas import" in content:
                content = content.replace(
                    "from src.api.schemas import",
                    f"{import_line}\nfrom src.api.schemas import"
                )
            else:
                # Add after last import
                lines = content.split("\n")
                last_import = 0
                for i, line in enumerate(lines):
                    if line.startswith("from ") or line.startswith("import "):
                        last_import = i
                lines.insert(last_import + 1, import_line)
                content = "\n".join(lines)

        # Check if this function already has audit logging
        # Find the function and check if audit_logger.log is already there
        func_pattern = rf"(async\s+def\s+{func_name}\([^)]*\):.*?)((?=\nasync\s+def\s+|\n@\w+_router\.|\nclass\s|\Z))"
        match = re.search(func_pattern, content, re.DOTALL)
        if not match:
            print(f"SKIP: {func_name} not found in {filename}")
            continue

        func_body = match.group(1)
        if "audit_logger.log" in func_body:
            print(f"SKIP: {func_name} already has audit logging")
            continue

        # Find the return statement to insert before it
        func_start = match.start(1)
        func_end = match.start(2) if match.start(2) > 0 else len(content)

        # Find the last return or yield in the function body
        func_content = content[func_start:func_end]
        lines = func_content.split("\n")

        # Find the indentation of the function body
        insert_idx = None
        for i in range(len(lines) - 1, -1, -1):
            stripped = lines[i].strip()
            if stripped.startswith("return ") or stripped == "return":
                insert_idx = i
                break
            if stripped.startswith("await ") or stripped.startswith("return JSON"):
                insert_idx = i
                break

        if insert_idx is None:
            # Insert at the end of the function
            insert_idx = len(lines) - 1

        # Determine indent from the return line
        indent = len(lines[insert_idx]) - len(lines[insert_idx].lstrip())

        # Build the audit log line
        audit_line = (
            f"{' ' * indent}audit_logger.log(\n"
            f"{' ' * (indent + 4)}AuditAction.{action},\n"
            f"{' ' * (indent + 4)}detail={detail_expr.split('detail=')[1] if 'detail=' in detail_expr else '{}'},\n"
            f"{' ' * indent})"
        )

        # Insert before the return
        lines.insert(insert_idx, "")
        lines.insert(insert_idx + 1, f"{' ' * indent}# Audit trail: admin action")
        lines.insert(insert_idx + 2, audit_line)

        # Reconstruct the function
        new_func = "\n".join(lines)
        content = content[:func_start] + new_func + content[func_end:]

        filepath.write_text(content, encoding="utf-8")
        print(f"  Added audit: {filename}/{func_name} -> {action}")

    print("\nDone!")


if __name__ == "__main__":
    add_audit_logging(Path("src/api/routers"))
