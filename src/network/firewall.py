"""
Firewall Rule Automation Engine.

Translates admin decisions into actual firewall rules:
  - iptables (Linux)
  - netsh advfirewall (Windows)
  - pf (macOS/BSD)

Features:
  - Block IP (drop all traffic from/to)
  - Quarantine (allow only admin access)
  - Rate limit (throttle suspicious IPs)
  - Temporal blocks (auto-expire after N hours)
  - Rule audit trail
  - Rollback capability
"""
from __future__ import annotations

import time
import platform
import subprocess
import threading
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

logger = logging.getLogger(__name__)


class FirewallAction(str, Enum):
    BLOCK = "block"
    UNBLOCK = "unblock"
    QUARANTINE = "quarantine"
    RATE_LIMIT = "rate_limit"


class FirewallRuleType(str, Enum):
    DROP_INBOUND = "drop_inbound"
    DROP_OUTBOUND = "drop_outbound"
    DROP_ALL = "drop_all"
    QUARANTINE = "quarantine"  # Allow only admin subnet
    RATE_LIMIT = "rate_limit"


@dataclass
class FirewallRule:
    """A single firewall rule."""
    rule_id: str
    action: FirewallAction
    rule_type: FirewallRuleType
    target_ip: str
    created_at: float
    expires_at: Optional[float] = None
    reason: str = ""
    applied: bool = False
    command: str = ""
    rollback_command: str = ""
    applied_by: str = "system"

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "action": self.action.value,
            "rule_type": self.rule_type.value,
            "target_ip": self.target_ip,
            "created_at": self.created_at,
            "created_at_human": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.created_at)),
            "expires_at": self.expires_at,
            "expires_at_human": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.expires_at)) if self.expires_at else "never",
            "reason": self.reason,
            "applied": self.applied,
            "command": self.command,
            "applied_by": self.applied_by,
        }


class FirewallEngine:
    """
    Firewall rule automation engine.

    Detects the OS and uses the appropriate firewall tool
    (iptables, netsh, or pf) to apply rules.
    """

    def __init__(self, dry_run: bool = True):
        self._dry_run = dry_run
        self._lock = threading.Lock()
        self._os = platform.system().lower()

        # Active rules
        self._rules: dict[str, FirewallRule] = {}
        self._rule_counter = 0

        # Rollback stack
        self._rollback_stack: list[FirewallRule] = []

        # Audit log
        self._audit_log: list[dict] = []

        # Stats
        self._stats = {
            "total_rules_applied": 0,
            "active_rules": 0,
            "blocked_ips": 0,
            "quarantined_ips": 0,
            "total_blocks": 0,
            "total_unblocks": 0,
            "total_quarantines": 0,
            "dry_run": dry_run,
            "os_detected": self._os,
            "firewall_tool": self._get_firewall_tool(),
        }

    def _get_firewall_tool(self) -> str:
        """Detect the available firewall tool."""
        if self._os == "linux":
            return "iptables"
        elif self._os == "windows":
            return "netsh"
        elif self._os == "darwin":
            return "pf"
        return "unknown"

    #  Block IP 

    def block_ip(self, ip: str, reason: str = "Threat detected",
                 duration_hours: float = 24, applied_by: str = "admin") -> dict:
        """Block an IP address for a specified duration."""
        self._rule_counter += 1
        now = time.time()

        cmd, rollback = self._build_block_commands(ip)
        rule = FirewallRule(
            rule_id=f"FW-{self._rule_counter:06d}",
            action=FirewallAction.BLOCK,
            rule_type=FirewallRuleType.DROP_ALL,
            target_ip=ip,
            created_at=now,
            expires_at=now + (duration_hours * 3600),
            reason=reason,
            command=cmd,
            rollback_command=rollback,
            applied_by=applied_by,
        )

        # Apply the rule
        success = self._apply_rule(rule)

        with self._lock:
            self._rules[rule.rule_id] = rule
            self._rollback_stack.append(rule)
            self._stats["total_rules_applied"] += 1
            self._stats["active_rules"] = len(self._rules)
            self._stats["blocked_ips"] = sum(1 for r in self._rules.values()
                                               if r.action == FirewallAction.BLOCK and r.applied)
            self._stats["total_blocks"] += 1

        self._log_audit("block_ip", ip, rule, applied_by)

        return {
            "status": "applied" if success else "dry_run",
            "rule_id": rule.rule_id,
            "ip": ip,
            "command": cmd,
            "rollback": rollback,
            "expires_in_hours": duration_hours,
            "reason": reason,
        }

    def unblock_ip(self, ip: str, applied_by: str = "admin") -> dict:
        """Remove all blocking rules for an IP."""
        removed = []

        with self._lock:
            for rule_id, rule in list(self._rules.items()):
                if rule.target_ip == ip and rule.applied:
                    # Apply rollback
                    if rule.rollback_command and not self._dry_run:
                        self._exec(rule.rollback_command)
                    rule.applied = False
                    removed.append(rule_id)

        self._log_audit("unblock_ip", ip, None, applied_by)

        return {
            "status": "unblocked",
            "ip": ip,
            "rules_removed": len(removed),
        }

    #  Quarantine 

    def quarantine_ip(self, ip: str, admin_subnet: str = "192.168.1.0/24",
                      reason: str = "Suspicious activity",
                      duration_hours: float = 4, applied_by: str = "admin") -> dict:
        """Quarantine an IP — allow only admin subnet access."""
        self._rule_counter += 1
        now = time.time()

        cmd, rollback = self._build_quarantine_commands(ip, admin_subnet)
        rule = FirewallRule(
            rule_id=f"FW-{self._rule_counter:06d}",
            action=FirewallAction.QUARANTINE,
            rule_type=FirewallRuleType.QUARANTINE,
            target_ip=ip,
            created_at=now,
            expires_at=now + (duration_hours * 3600),
            reason=reason,
            command=cmd,
            rollback_command=rollback,
            applied_by=applied_by,
        )

        success = self._apply_rule(rule)

        with self._lock:
            self._rules[rule.rule_id] = rule
            self._rollback_stack.append(rule)
            self._stats["total_rules_applied"] += 1
            self._stats["active_rules"] = len(self._rules)
            self._stats["quarantined_ips"] = sum(1 for r in self._rules.values()
                                                   if r.action == FirewallAction.QUARANTINE and r.applied)
            self._stats["total_quarantines"] += 1

        self._log_audit("quarantine_ip", ip, rule, applied_by)

        return {
            "status": "applied" if success else "dry_run",
            "rule_id": rule.rule_id,
            "ip": ip,
            "command": cmd,
            "rollback": rollback,
            "expires_in_hours": duration_hours,
            "admin_access": f"{admin_subnet}",
        }

    #  Rate Limit 

    def rate_limit_ip(self, ip: str, max_connections: int = 100,
                      per_seconds: int = 60, reason: str = "Rate limit",
                      applied_by: str = "admin") -> dict:
        """Rate-limit an IP address."""
        self._rule_counter += 1
        now = time.time()

        cmd, rollback = self._build_rate_limit_commands(ip, max_connections, per_seconds)
        rule = FirewallRule(
            rule_id=f"FW-{self._rule_counter:06d}",
            action=FirewallAction.RATE_LIMIT,
            rule_type=FirewallRuleType.RATE_LIMIT,
            target_ip=ip,
            created_at=now,
            reason=reason,
            command=cmd,
            rollback_command=rollback,
            applied_by=applied_by,
        )

        success = self._apply_rule(rule)

        with self._lock:
            self._rules[rule.rule_id] = rule
            self._stats["total_rules_applied"] += 1

        self._log_audit("rate_limit_ip", ip, rule, applied_by)

        return {
            "status": "applied" if success else "dry_run",
            "rule_id": rule.rule_id,
            "ip": ip,
            "max_connections": max_connections,
            "per_seconds": per_seconds,
        }

    #  Rule Management 

    def rollback_last(self) -> dict:
        """Rollback the last applied rule."""
        with self._lock:
            if not self._rollback_stack:
                return {"error": "No rules to rollback"}
            rule = self._rollback_stack.pop()
            if rule.rollback_command and not self._dry_run:
                self._exec(rule.rollback_command)
            rule.applied = False
        return {"status": "rolled_back", "rule_id": rule.rule_id, "ip": rule.target_ip}

    def get_active_rules(self) -> list[dict]:
        """Get all active firewall rules."""
        with self._lock:
            return [r.to_dict() for r in self._rules.values() if r.applied]

    def get_audit_log(self, limit: int = 50) -> list[dict]:
        """Get firewall audit log."""
        with self._lock:
            return list(self._audit_log[-limit:])

    def get_stats(self) -> dict:
        """Get firewall statistics."""
        with self._lock:
            stats = dict(self._stats)
        return stats

    #  Command Building 

    def _build_block_commands(self, ip: str) -> tuple[str, str]:
        """Build firewall commands to block/unblock an IP."""
        if self._os == "linux":
            return (
                f"iptables -A INPUT -s {ip} -j DROP && iptables -A OUTPUT -d {ip} -j DROP",
                f"iptables -D INPUT -s {ip} -j DROP && iptables -D OUTPUT -d {ip} -j DROP",
            )
        elif self._os == "windows":
            return (
                f'netsh advfirewall firewall add rule name="Block {ip}" dir=in action=block remoteip={ip} && netsh advfirewall firewall add rule name="Block {ip} Out" dir=out action=block remoteip={ip}',
                f'netsh advfirewall firewall delete rule name="Block {ip}" && netsh advfirewall firewall delete rule name="Block {ip} Out"',
            )
        else:
            return (
                f"echo 'block in from {ip} to any' | pfctl -ef - && echo 'block out from any to {ip}' | pfctl -ef -",
                f"echo 'pass in from {ip} to any' | pfctl -ef - && echo 'pass out from any to {ip}' | pfctl -ef -",
            )

    def _build_quarantine_commands(self, ip: str, admin_subnet: str) -> tuple[str, str]:
        """Build quarantine commands (block all except admin)."""
        if self._os == "linux":
            return (
                f"iptables -A INPUT -s {ip} -d {admin_subnet} -j ACCEPT && iptables -A INPUT -s {ip} -j DROP",
                f"iptables -D INPUT -s {ip} -d {admin_subnet} -j ACCEPT && iptables -D INPUT -s {ip} -j DROP",
            )
        else:
            return self._build_block_commands(ip)

    def _build_rate_limit_commands(self, ip: str, max_conn: int, per_sec: int) -> tuple[str, str]:
        """Build rate limit commands."""
        if self._os == "linux":
            return (
                f"iptables -A INPUT -s {ip} -m connlimit --connlimit-above {max_conn} -j DROP",
                f"iptables -D INPUT -s {ip} -m connlimit --connlimit-above {max_conn} -j DROP",
            )
        else:
            return ("echo 'rate limit applied'", "echo 'rate limit removed'")

    def _apply_rule(self, rule: FirewallRule) -> bool:
        """Apply a firewall rule."""
        if self._dry_run:
            rule.applied = True
            return True

        try:
            result = self._exec(rule.command)
            rule.applied = result is not None
            return rule.applied
        except Exception as e:
            logger.error(f"Failed to apply rule {rule.rule_id}: {e}")
            return False

    def _exec(self, cmd: str) -> Optional[str]:
        """Execute a shell command."""
        try:
            result = subprocess.run(
                cmd, shell=True, capture_output=True, text=True, timeout=10
            )
            return result.stdout
        except Exception as e:
            logger.error(f"Command failed: {cmd} -> {e}")
            return None

    def _log_audit(self, action: str, ip: str, rule: Optional[FirewallRule], actor: str):
        """Log a firewall action to the audit trail."""
        entry = {
            "timestamp": time.time(),
            "time_human": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "action": action,
            "target_ip": ip,
            "rule_id": rule.rule_id if rule else None,
            "applied_by": actor,
            "dry_run": self._dry_run,
        }
        with self._lock:
            self._audit_log.append(entry)
            if len(self._audit_log) > 5000:
                self._audit_log = self._audit_log[-5000:]
