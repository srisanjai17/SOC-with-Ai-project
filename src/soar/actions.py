"""Automated Response Actions — built-in actions that SOAR playbooks can execute.

Each action simulates what a real SOAR platform would do:
  - Block IP at firewall
  - Reset user credentials
  - Isolate host from network
  - Disable user account
  - Create ticket in ticketing system
  - Send alert to Slack/Teams
  - Enrich with threat intel
  - Quarantine file

In production, these would call real APIs (firewall, Active Directory, etc.).
For the demo, they log the action and track execution history.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from src.models import Alert, TriageAction


class ResponseAction(str, Enum):
    """Available automated response actions."""
    BLOCK_IP = "block_ip"
    RESET_CREDENTIALS = "reset_credentials"
    ISOLATE_HOST = "isolate_host"
    DISABLE_ACCOUNT = "disable_account"
    CREATE_TICKET = "create_ticket"
    SEND_NOTIFICATION = "send_notification"
    ENRICH_IOC = "enrich_ioc"
    QUARANTINE_FILE = "quarantine_file"
    BLOCK_DOMAIN = "block_domain"
    REVIEW_USER_ACTIVITY = "review_user_activity"


class ActionResult:
    """Result of executing a response action."""

    def __init__(
        self,
        action: str,
        target: str,
        success: bool,
        message: str,
        details: Optional[dict] = None,
    ):
        self.action = action
        self.target = target
        self.success = success
        self.message = message
        self.details = details or {}
        self.timestamp = datetime.now(timezone.utc)

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "target": self.target,
            "success": self.success,
            "message": self.message,
            "details": self.details,
            "timestamp": self.timestamp.isoformat(),
        }


class ActionRegistry:
    """Registry of available response actions with execution logic."""

    def __init__(self, dry_run: bool = True):
        self.dry_run = dry_run
        self._execution_log: list[ActionResult] = []
        self._blocked_ips: set[str] = set()
        self._isolated_hosts: set[str] = set()
        self._disabled_accounts: set[str] = set()
        self._quarantined_files: set[str] = set()

    def execute(self, action: ResponseAction, alert: Alert, params: Optional[dict] = None) -> ActionResult:
        """Execute a response action against an alert."""
        params = params or {}
        handlers = {
            ResponseAction.BLOCK_IP: self._block_ip,
            ResponseAction.RESET_CREDENTIALS: self._reset_credentials,
            ResponseAction.ISOLATE_HOST: self._isolate_host,
            ResponseAction.DISABLE_ACCOUNT: self._disable_account,
            ResponseAction.CREATE_TICKET: self._create_ticket,
            ResponseAction.SEND_NOTIFICATION: self._send_notification,
            ResponseAction.ENRICH_IOC: self._enrich_ioc,
            ResponseAction.QUARANTINE_FILE: self._quarantine_file,
            ResponseAction.BLOCK_DOMAIN: self._block_domain,
            ResponseAction.REVIEW_USER_ACTIVITY: self._review_user_activity,
        }

        handler = handlers.get(action)
        if not handler:
            result = ActionResult(
                action=action.value,
                target="unknown",
                success=False,
                message=f"Unknown action: {action.value}",
            )
        else:
            result = handler(alert, params)

        self._execution_log.append(result)
        return result

    def get_execution_log(self) -> list[dict]:
        return [r.to_dict() for r in self._execution_log]

    def get_stats(self) -> dict:
        total = len(self._execution_log)
        success = sum(1 for r in self._execution_log if r.success)
        return {
            "total_executions": total,
            "successful": success,
            "failed": total - success,
            "blocked_ips": len(self._blocked_ips),
            "isolated_hosts": len(self._isolated_hosts),
            "disabled_accounts": len(self._disabled_accounts),
            "quarantined_files": len(self._quarantined_files),
            "dry_run": self.dry_run,
        }

    #  Action implementations 

    def _block_ip(self, alert: Alert, params: dict) -> ActionResult:
        ip = params.get("ip") or alert.metadata.source_ip or "unknown"
        if self.dry_run:
            self._blocked_ips.add(ip)
            return ActionResult(
                action="block_ip",
                target=ip,
                success=True,
                message=f"[DRY RUN] Would block IP {ip} at firewall",
                details={"firewall": " Palo Alto", "rule": f"BLOCK-{ip.replace('.','-')}"},
            )
        # Real implementation would call firewall API
        self._blocked_ips.add(ip)
        return ActionResult(
            action="block_ip",
            target=ip,
            success=True,
            message=f"Blocked IP {ip} at perimeter firewall",
            details={"rule_id": f"FW-BLOCK-{int(time.time())}", "expires": "24h"},
        )

    def _reset_credentials(self, alert: Alert, params: dict) -> ActionResult:
        user = params.get("user") or alert.metadata.user or "unknown"
        if self.dry_run:
            return ActionResult(
                action="reset_credentials",
                target=user,
                success=True,
                message=f"[DRY RUN] Would reset credentials for {user}",
                details={"force_logout": True, "notify_user": True},
            )
        self._disabled_accounts.discard(user)  # Re-enable after reset
        return ActionResult(
            action="reset_credentials",
            target=user,
            success=True,
            message=f"Forced password reset for {user} across all systems",
            details={
                "reset_token_sent": True,
                "sessions_invalidated": True,
                "mfa_reset": False,
            },
        )

    def _isolate_host(self, alert: Alert, params: dict) -> ActionResult:
        host = params.get("hostname") or alert.metadata.hostname or "unknown"
        if self.dry_run:
            self._isolated_hosts.add(host)
            return ActionResult(
                action="isolate_host",
                target=host,
                success=True,
                message=f"[DRY RUN] Would isolate host {host} from network",
                details={"method": "EDR network quarantine", "allow_management": True},
            )
        self._isolated_hosts.add(host)
        return ActionResult(
            action="isolate_host",
            target=host,
            success=True,
            message=f"Host {host} isolated from network via EDR quarantine",
            details={
                "quarantine_id": f"Q-{int(time.time())}",
                "management_access": True,
                "forensics_snapshot": True,
            },
        )

    def _disable_account(self, alert: Alert, params: dict) -> ActionResult:
        user = params.get("user") or alert.metadata.user or "unknown"
        if self.dry_run:
            self._disabled_accounts.add(user)
            return ActionResult(
                action="disable_account",
                target=user,
                success=True,
                message=f"[DRY RUN] Would disable account {user}",
                details={"source": "Active Directory"},
            )
        self._disabled_accounts.add(user)
        return ActionResult(
            action="disable_account",
            target=user,
            success=True,
            message=f"Account {user} disabled in Active Directory",
            details={"dn": f"CN={user},OU=Users,DC=corp,DC=com", "locked": True},
        )

    def _create_ticket(self, alert: Alert, params: dict) -> ActionResult:
        priority = params.get("priority", "P2")
        title = alert.title[:80]
        return ActionResult(
            action="create_ticket",
            target=f"INC-{int(time.time())}",
            success=True,
            message=f"Created incident ticket: {title}",
            details={
                "ticket_id": f"INC-{int(time.time())}",
                "priority": priority,
                "assignee": "SOC Tier 1",
                "category": alert.category,
                "sla_hours": 4 if priority == "P1" else 24,
            },
        )

    def _send_notification(self, alert: Alert, params: dict) -> ActionResult:
        channel = params.get("channel", "slack")
        message = f" [{alert.severity.upper()}] {alert.title}"
        return ActionResult(
            action="send_notification",
            target=channel,
            success=True,
            message=f"Notification sent to {channel}",
            details={"channel": channel, "message": message[:200]},
        )

    def _enrich_ioc(self, alert: Alert, params: dict) -> ActionResult:
        ip = alert.metadata.source_ip or "unknown"
        return ActionResult(
            action="enrich_ioc",
            target=ip,
            success=True,
            message=f"Enriched IOCs for {ip}",
            details={
                "virustotal": "3/70 detections",
                "abuseipdb": "confidence 85%",
                "whois": "Registrar: Unknown",
                "geo": "Country: RU",
            },
        )

    def _quarantine_file(self, alert: Alert, params: dict) -> ActionResult:
        filepath = params.get("filepath", "unknown")
        file_hash = alert.metadata.file_hash or "N/A"
        if self.dry_run:
            self._quarantined_files.add(file_hash)
            return ActionResult(
                action="quarantine_file",
                target=file_hash,
                success=True,
                message=f"[DRY RUN] Would quarantine file {filepath}",
                details={"hash": file_hash, "original_path": filepath},
            )
        self._quarantined_files.add(file_hash)
        return ActionResult(
            action="quarantine_file",
            target=file_hash,
            success=True,
            message=f"File quarantined: {filepath}",
            details={"quarantine_path": f"/quarantine/{file_hash}", "hash": file_hash},
        )

    def _block_domain(self, alert: Alert, params: dict) -> ActionResult:
        domain = params.get("domain") or alert.metadata.domain or "unknown"
        return ActionResult(
            action="block_domain",
            target=domain,
            success=True,
            message=f"Blocked domain {domain} at DNS proxy",
            details={"dns_server": "Infoblox", "ttl": "24h"},
        )

    def _review_user_activity(self, alert: Alert, params: dict) -> ActionResult:
        user = params.get("user") or alert.metadata.user or "unknown"
        return ActionResult(
            action="review_user_activity",
            target=user,
            success=True,
            message=f"Queued user activity review for {user}",
            details={
                "review_window": "72h",
                "check_logins": True,
                "check_file_access": True,
                "check_email": True,
            },
        )
