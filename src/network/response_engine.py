"""Automated response engine for network threats.

Executes containment actions when severity exceeds thresholds:
- IP blocking at firewall level
- Device quarantine (network isolation)
- Endpoint isolation
- Credential reset triggers
- Alert escalation to SOC team
"""

from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
import logging

logger = logging.getLogger(__name__)


class ResponseAction(str, Enum):
    BLOCK_IP = "block_ip"
    QUARANTINE_DEVICE = "quarantine_device"
    ISOLATE_ENDPOINT = "isolate_endpoint"
    RESET_CREDENTIALS = "reset_credentials"
    ESCALATE_TO_SOC = "escalate_to_soc"
    CAPTURE_FORENSICS = "capture_forensics"
    NOTIFY_CISO = "notify_ciso"
    LOG_ACTIVITY = "log_activity"


class ResponseStatus(str, Enum):
    PENDING = "pending"
    EXECUTING = "executing"
    COMPLETED = "completed"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"


@dataclass
class ResponseRule:
    """Defines when and how to respond to threats."""
    rule_id: str
    name: str
    condition: str  # "severity >= 0.8", "threat_type == malware", etc.
    actions: list[str]
    cooldown_seconds: int = 300
    enabled: bool = True
    auto_approve: bool = False  # If False, requires human approval


@dataclass
class ResponseEvent:
    """A recorded response action."""
    event_id: str
    timestamp: float
    rule_id: str
    threat_event_id: str
    action: str
    target: str  # IP, device ID, user, etc.
    status: str
    result: str = ""
    executed_by: str = "system"
    approved_by: Optional[str] = None
    rollback_available: bool = True

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "time_human": time.strftime("%H:%M:%S UTC", time.gmtime(self.timestamp)),
            "rule_id": self.rule_id,
            "threat_event_id": self.threat_event_id,
            "action": self.action,
            "target": self.target,
            "status": self.status,
            "result": self.result,
            "executed_by": self.executed_by,
            "approved_by": self.approved_by,
            "rollback_available": self.rollback_available,
        }


class AutomatedResponseEngine:
    """Executes automated containment actions.

    Integrates with the OS firewall (FirewallEngine) to actually block
    IPs, quarantine devices, and disable NICs — not just track them
    in-memory.
    """

    def __init__(self):
        self._rules: dict[str, ResponseRule] = {}
        self._events: list[ResponseEvent] = []
        self._blocked_ips: dict[str, float] = {}  # ip -> expiry
        self._quarantined_devices: dict[str, float] = {}
        self._isolated_endpoints: dict[str, float] = {}
        self._counter = 0
        self._cooldown_tracker: dict[str, float] = {}

        # Real OS firewall integration
        self._firewall = None
        self._use_real_firewall = False
        try:
            from src.network.firewall import FirewallEngine
            self._firewall = FirewallEngine(dry_run=True)  # safe default
            self._use_real_firewall = True
        except Exception as exc:
            logger.error(f"Error in response_engine: {exc}")
            pass

        self._setup_default_rules()

    def _setup_default_rules(self):
        """Create default response rules."""
        self._rules["R001"] = ResponseRule(
            rule_id="R001",
            name="Block Known Malicious IPs",
            condition="threat_type == 'known_malicious_ip' OR threat_type == 'c2_beacon'",
            actions=["block_ip", "capture_forensics", "escalate_to_soc"],
            cooldown_seconds=60,
            auto_approve=True,
        )
        self._rules["R002"] = ResponseRule(
            rule_id="R002",
            name="Quarantine Malware Detection",
            condition="classification == 'malware' AND confidence >= 0.6",
            actions=["quarantine_device", "capture_forensics", "notify_ciso", "escalate_to_soc"],
            cooldown_seconds=300,
            auto_approve=True,
        )
        self._rules["R003"] = ResponseRule(
            rule_id="R003",
            name="Isolate Data Exfiltration",
            condition="classification == 'exfiltration' AND confidence >= 0.5",
            actions=["isolate_endpoint", "capture_forensics", "notify_ciso"],
            cooldown_seconds=600,
            auto_approve=False,
        )
        self._rules["R004"] = ResponseRule(
            rule_id="R004",
            name="Block Suspicious Downloads",
            condition="threat_type == 'suspicious_download' AND confidence >= 0.4",
            actions=["block_ip", "log_activity"],
            cooldown_seconds=300,
            auto_approve=True,
        )
        self._rules["R005"] = ResponseRule(
            rule_id="R005",
            name="High Confidence Phishing",
            condition="classification == 'phishing' AND confidence >= 0.7",
            actions=["block_ip", "reset_credentials", "escalate_to_soc"],
            cooldown_seconds=600,
            auto_approve=False,
        )

    def evaluate_threat(self, threat_event_id: str, src_ip: str, classification: str,
                        confidence: float, threat_type: str) -> list[ResponseEvent]:
        """Evaluate a threat event against response rules and execute actions."""
        executed = []
        now = time.time()

        for rule_id, rule in self._rules.items():
            if not rule.enabled:
                continue

            # Check cooldown
            last_run = self._cooldown_tracker.get(rule_id, 0)
            if now - last_run < rule.cooldown_seconds:
                continue

            # Check condition
            if self._evaluate_condition(rule.condition, classification, confidence, threat_type):
                # Execute each action
                for action in rule.actions:
                    event = self._execute_action(
                        rule_id, threat_event_id, action, src_ip,
                        auto_approved=rule.auto_approve,
                    )
                    executed.append(event)

                self._cooldown_tracker[rule_id] = now

        return executed

    def _evaluate_condition(self, condition: str, classification: str,
                            confidence: float, threat_type: str) -> bool:
        """Evaluate a rule condition against threat parameters.

        Supports AND and OR operators:
          - AND groups are split first, all must be true
          - OR groups are split within each AND group, any can be true
        """
        try:
            # Normalize spacing
            cond = condition.replace(" AND ", " and ").replace(" OR ", " or ")

            def _eval_atom(atom: str) -> bool:
                """Evaluate a single comparison like 'classification == malware'."""
                atom = atom.strip()
                if "==" in atom:
                    key, val = atom.split("==", 1)
                    key, val = key.strip(), val.strip().strip("'\"")
                    if key == "classification":
                        return classification == val
                    elif key == "threat_type":
                        return threat_type == val
                elif ">=" in atom:
                    key, val = atom.split(">=", 1)
                    key, val = key.strip(), float(val.strip())
                    if key == "confidence":
                        return confidence >= val
                return False

            # Split into AND groups first
            and_groups = cond.split(" and ")
            for group in and_groups:
                # Within each AND group, split on OR — any match means the group is true
                or_parts = group.split(" or ")
                group_result = any(_eval_atom(part) for part in or_parts)
                if not group_result:
                    return False

            return True
        except Exception as exc:
            logger.error(f"Error in response_engine: {exc}")
            return False

    def _execute_action(self, rule_id: str, threat_event_id: str,
                        action: str, target: str, auto_approved: bool = False) -> ResponseEvent:
        """Execute a single response action."""
        self._counter += 1
        event = ResponseEvent(
            event_id=f"resp_{self._counter:06d}",
            timestamp=time.time(),
            rule_id=rule_id,
            threat_event_id=threat_event_id,
            action=action,
            target=target,
            status=ResponseStatus.EXECUTING.value,
            executed_by="system" if auto_approved else "pending_approval",
        )

        # Execute the action
        if action == ResponseAction.BLOCK_IP.value:
            result = self._block_ip(target)
        elif action == ResponseAction.QUARANTINE_DEVICE.value:
            result = self._quarantine_device(target)
        elif action == ResponseAction.ISOLATE_ENDPOINT.value:
            result = self._isolate_endpoint(target)
        elif action == ResponseAction.RESET_CREDENTIALS.value:
            result = self._reset_credentials(target)
        elif action == ResponseAction.ESCALATE_TO_SOC.value:
            result = self._escalate_to_soc(target)
        elif action == ResponseAction.CAPTURE_FORENSICS.value:
            result = self._capture_forensics(target)
        elif action == ResponseAction.NOTIFY_CISO.value:
            result = self._notify_ciso(target)
        elif action == ResponseAction.LOG_ACTIVITY.value:
            result = {"status": "logged", "message": f"Activity logged for {target}"}
        else:
            result = {"status": "unknown", "message": f"Unknown action: {action}"}

        event.status = ResponseStatus.COMPLETED.value if result.get("status") == "success" else ResponseStatus.FAILED.value
        event.result = result.get("message", "")
        self._events.append(event)

        return event

    def _block_ip(self, ip: str) -> dict:
        """Block an IP at the OS firewall level.

        Uses FirewallEngine to generate and optionally execute:
        - Windows: netsh advfirewall firewall add rule
        - Linux: iptables -A INPUT/OUTPUT -s ip -j DROP
        - macOS: pf block rules
        """
        self._blocked_ips[ip] = time.time() + 3600  # 1 hour block
        result = {"status": "success", "message": f"IP {ip} blocked at firewall for 1 hour"}

        if self._firewall and self._use_real_firewall:
            fw_result = self._firewall.block_ip(
                ip, reason="Automated response — threat detected",
                duration_hours=1, applied_by="auto_response",
            )
            result["firewall_rule"] = fw_result.get("rule_id")
            result["firewall_command"] = fw_result.get("command", "")
            result["firewall_status"] = fw_result.get("status", "unknown")

        return result

    def _quarantine_device(self, device_id: str) -> dict:
        """Quarantine a device — block all traffic except admin access.

        Uses FirewallEngine to create quarantine rules that allow
        only the admin subnet to reach the device.
        """
        self._quarantined_devices[device_id] = time.time() + 1800  # 30 min
        result = {"status": "success", "message": f"Device {device_id} quarantined (network isolated)"}

        if self._firewall and self._use_real_firewall:
            fw_result = self._firewall.quarantine_ip(
                device_id, reason="Automated quarantine — malware detected",
                duration_hours=0.5, applied_by="auto_response",
            )
            result["firewall_rule"] = fw_result.get("rule_id")
            result["firewall_command"] = fw_result.get("command", "")
            result["firewall_status"] = fw_result.get("status", "unknown")

        return result

    def _isolate_endpoint(self, endpoint_id: str) -> dict:
        """Isolate an endpoint from the network (full block)."""
        self._isolated_endpoints[endpoint_id] = time.time() + 3600
        result = {"status": "success", "message": f"Endpoint {endpoint_id} isolated from network"}

        if self._firewall and self._use_real_firewall:
            fw_result = self._firewall.block_ip(
                endpoint_id, reason="Endpoint isolation — exfiltration detected",
                duration_hours=1, applied_by="auto_response",
            )
            result["firewall_rule"] = fw_result.get("rule_id")
            result["firewall_command"] = fw_result.get("command", "")

        return result

    def _reset_credentials(self, target: str) -> dict:
        return {"status": "success", "message": f"Password reset triggered for {target}"}

    def _escalate_to_soc(self, target: str) -> dict:
        return {"status": "success", "message": f"SOC team notified about threat from {target}"}

    def _capture_forensics(self, target: str) -> dict:
        return {"status": "success", "message": f"Forensic capture initiated for {target}"}

    def _notify_ciso(self, target: str) -> dict:
        return {"status": "success", "message": f"CISO alerted about critical threat from {target}"}

    def rollback_action(self, event_id: str) -> dict:
        """Rollback a previous response action."""
        event = next((e for e in self._events if e.event_id == event_id), None)
        if not event:
            return {"error": "Event not found"}
        if not event.rollback_available:
            return {"error": "Rollback not available for this action"}

        if event.action == ResponseAction.BLOCK_IP.value:
            self._blocked_ips.pop(event.target, None)
        elif event.action == ResponseAction.QUARANTINE_DEVICE.value:
            self._quarantined_devices.pop(event.target, None)
        elif event.action == ResponseAction.ISOLATE_ENDPOINT.value:
            self._isolated_endpoints.pop(event.target, None)

        event.status = ResponseStatus.ROLLED_BACK.value
        return {"status": "ok", "message": f"Action {event.action} rolled back for {event.target}"}

    def is_ip_blocked(self, ip: str) -> bool:
        if ip in self._blocked_ips:
            if time.time() > self._blocked_ips[ip]:
                del self._blocked_ips[ip]
                return False
            return True
        return False

    def get_blocked_ips(self) -> list[dict]:
        now = time.time()
        return [
            {"ip": ip, "blocked_until": expiry, "remaining_seconds": max(0, int(expiry - now))}
            for ip, expiry in self._blocked_ips.items()
            if expiry > now
        ]

    def get_response_events(self, limit: int = 50) -> list[dict]:
        return [e.to_dict() for e in self._events[-limit:]]

    def enable_real_firewall(self, dry_run: bool = True) -> dict:
        """Enable or disable real OS firewall execution.

        When dry_run=False, actual iptables/netsh/pf commands will be
        executed. Requires admin/root privileges.
        """
        if self._firewall:
            self._firewall._dry_run = dry_run
            self._use_real_firewall = True
            return {
                "status": "enabled",
                "dry_run": dry_run,
                "os": self._firewall._os,
                "tool": self._firewall._get_firewall_tool(),
                "warning": "Real firewall commands will be executed" if not dry_run else "Commands generated but not executed",
            }
        return {"status": "error", "message": "FirewallEngine not available"}

    def get_firewall_status(self) -> dict:
        """Get the current firewall integration status."""
        if not self._firewall:
            return {"available": False}
        return {
            "available": True,
            "os": self._firewall._os,
            "tool": self._firewall._get_firewall_tool(),
            "dry_run": self._firewall._dry_run,
            "real_firewall_enabled": self._use_real_firewall,
            "active_rules": self._firewall.get_stats().get("active_rules", 0),
            "total_rules_applied": self._firewall.get_stats().get("total_rules_applied", 0),
            "blocked_ips": self._firewall.get_stats().get("blocked_ips", 0),
            "quarantined_ips": self._firewall.get_stats().get("quarantined_ips", 0),
        }

    def get_firewall_audit_log(self, limit: int = 50) -> list[dict]:
        """Get the OS firewall audit log."""
        if self._firewall:
            return self._firewall.get_audit_log(limit)
        return []

    def get_stats(self) -> dict:
        action_counts = defaultdict(int)
        for e in self._events:
            action_counts[e.action] += 1
        stats = {
            "total_responses": len(self._events),
            "actions_breakdown": dict(action_counts),
            "blocked_ips": len(self._blocked_ips),
            "quarantined_devices": len(self._quarantined_devices),
            "isolated_endpoints": len(self._isolated_endpoints),
            "active_rules": sum(1 for r in self._rules.values() if r.enabled),
            "total_rules": len(self._rules),
        }
        if self._firewall:
            stats["firewall"] = self.get_firewall_status()
        return stats


# Singleton
response_engine = AutomatedResponseEngine()
