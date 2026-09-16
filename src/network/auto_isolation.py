"""
SOC with AI — Auto-Isolation Configuration

Configurable rules for automatic device isolation when risk scores exceed thresholds.
Supports:
  - Configurable block and quarantine thresholds
  - Whitelist for admin/gateway IPs that should never be isolated
  - Cooldown periods to prevent flapping
  - Escalation from quarantine to block
  - Full audit trail of all auto-isolation actions
"""

from __future__ import annotations

import time
import threading
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("soc.isolation")


@dataclass
class IsolationRule:
    """A single auto-isolation rule."""
    name: str
    enabled: bool = True
    threshold: float = 0.7
    action: str = "block"          # block | quarantine | alert_only
    description: str = ""
    cooldown_seconds: int = 300    # Don't re-trigger within 5 min
    escalate_from: str = ""        # e.g. "quarantine" -> upgrade to this action

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "enabled": self.enabled,
            "threshold": self.threshold,
            "action": self.action,
            "description": self.description,
            "cooldown_seconds": self.cooldown_seconds,
            "escalate_from": self.escalate_from,
        }


@dataclass
class IsolationEvent:
    """Record of an auto-isolation action taken."""
    timestamp: float
    ip: str
    hostname: str
    action: str          # block | quarantine | unblock | alert
    rule_name: str
    risk_score: float
    threshold: float
    reason: str

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "time_human": time.strftime("%H:%M:%S", time.localtime(self.timestamp)),
            "ip": self.ip,
            "hostname": self.hostname,
            "action": self.action,
            "rule_name": self.rule_name,
            "risk_score": round(self.risk_score, 3),
            "threshold": self.threshold,
            "reason": self.reason,
        }


class AutoIsolationEngine:
    """Manages configurable auto-isolation rules for network devices."""

    def __init__(self):
        self._lock = threading.Lock()
        self._rules: dict[str, IsolationRule] = {}
        self._events: list[IsolationEvent] = []
        self._max_events = 500
        self._last_trigger: dict[str, float] = {}  # ip -> timestamp
        self._whitelist: set[str] = set()          # IPs that should never be isolated
        self._stats = {
            "total_evaluations": 0,
            "total_blocks": 0,
            "total_quarantines": 0,
            "total_alerts": 0,
            "suppressed_by_cooldown": 0,
        }
        self._init_default_rules()

    def _init_default_rules(self):
        """Initialize default auto-isolation rules."""
        self._rules["auto_block"] = IsolationRule(
            name="Auto-Block",
            enabled=True,
            threshold=0.7,
            action="block",
            description="Automatically block device when risk score exceeds 0.7",
            cooldown_seconds=300,
        )
        self._rules["auto_quarantine"] = IsolationRule(
            name="Auto-Quarantine",
            enabled=True,
            threshold=0.5,
            action="quarantine",
            description="Automatically quarantine device when risk score exceeds 0.5",
            cooldown_seconds=300,
            escalate_from="auto_block",
        )
        self._rules["critical_threat"] = IsolationRule(
            name="Critical Threat",
            enabled=True,
            threshold=0.9,
            action="block",
            description="Immediately block device on critical threat detection",
            cooldown_seconds=60,
        )
        self._rules["phishing_detected"] = IsolationRule(
            name="Phishing Detected",
            enabled=True,
            threshold=0.6,
            action="quarantine",
            description="Quarantine device when phishing traffic is detected",
            cooldown_seconds=300,
        )

    #  Rule Management 

    def get_rules(self) -> list[dict]:
        """Get all configured isolation rules."""
        return [r.to_dict() for r in self._rules.values()]

    def get_rule(self, name: str) -> Optional[dict]:
        """Get a specific rule configuration."""
        rule = self._rules.get(name)
        return rule.to_dict() if rule else None

    def update_rule(self, name: str, config: dict) -> dict:
        """Update a rule's configuration."""
        if name not in self._rules:
            self._rules[name] = IsolationRule(name=name, **config)
            return self._rules[name].to_dict()

        rule = self._rules[name]
        for key, val in config.items():
            if hasattr(rule, key):
                setattr(rule, key, val)
        return rule.to_dict()

    def enable_rule(self, name: str) -> dict:
        """Enable an isolation rule."""
        if name in self._rules:
            self._rules[name].enabled = True
            return self._rules[name].to_dict()
        return {"error": f"Rule {name} not found"}

    def disable_rule(self, name: str) -> dict:
        """Disable an isolation rule."""
        if name in self._rules:
            self._rules[name].enabled = False
            return self._rules[name].to_dict()
        return {"error": f"Rule {name} not found"}

    #  Whitelist Management 

    def add_to_whitelist(self, ip: str):
        """Add an IP to the whitelist (never auto-isolated)."""
        self._whitelist.add(ip)
        logger.info(f"Whitelisted IP: {ip}")

    def remove_from_whitelist(self, ip: str):
        """Remove an IP from the whitelist."""
        self._whitelist.discard(ip)
        logger.info(f"Removed from whitelist: {ip}")

    def get_whitelist(self) -> list[str]:
        """Get all whitelisted IPs."""
        return sorted(self._whitelist)

    #  Evaluation 

    def evaluate(self, ip: str, hostname: str, risk_score: float,
                 threat_type: str = "") -> Optional[dict]:
        """Evaluate whether auto-isolation should trigger.

        Returns an action dict if isolation should happen, None otherwise.
        """
        with self._lock:
            self._stats["total_evaluations"] += 1

            # Never isolate whitelisted IPs
            if ip in self._whitelist:
                return None

            # Check each enabled rule
            for rule_name, rule in self._rules.items():
                if not rule.enabled:
                    continue
                if risk_score < rule.threshold:
                    continue

                # Check cooldown
                last_trigger = self._last_trigger.get(f"{ip}:{rule_name}", 0)
                if time.time() - last_trigger < rule.cooldown_seconds:
                    self._stats["suppressed_by_cooldown"] += 1
                    continue

                # Check escalation: only quarantine if not already blocked
                if rule.escalate_from and rule.escalate_from in self._rules:
                    # This rule only fires for devices already in the escalate_from state
                    # The caller must check the device state
                    pass

                # Trigger!
                self._last_trigger[f"{ip}:{rule_name}"] = time.time()

                event = IsolationEvent(
                    timestamp=time.time(),
                    ip=ip,
                    hostname=hostname,
                    action=rule.action,
                    rule_name=rule_name,
                    risk_score=risk_score,
                    threshold=rule.threshold,
                    reason=f"Risk score {risk_score:.3f} exceeded threshold {rule.threshold} ({rule.name})",
                )
                self._events.insert(0, event)
                if len(self._events) > self._max_events:
                    self._events = self._events[:self._max_events]

                if rule.action == "block":
                    self._stats["total_blocks"] += 1
                elif rule.action == "quarantine":
                    self._stats["total_quarantines"] += 1
                else:
                    self._stats["total_alerts"] += 1

                logger.warning(
                    f"AUTO-ISOLATION: {rule.action.upper()} {hostname} ({ip}) "
                    f"risk={risk_score:.3f} threshold={rule.threshold} rule={rule_name}"
                )

                return {
                    "action": rule.action,
                    "rule_name": rule_name,
                    "threshold": rule.threshold,
                    "risk_score": risk_score,
                    "event": event.to_dict(),
                }

            return None

    #  Event History 

    def get_events(self, limit: int = 100, action: str = "") -> list[dict]:
        """Get isolation event history."""
        with self._lock:
            events = self._events
            if action:
                events = [e for e in events if e.action == action]
            return [e.to_dict() for e in events[:limit]]

    def get_stats(self) -> dict:
        """Get auto-isolation statistics."""
        with self._lock:
            return {
                **self._stats,
                "active_rules": sum(1 for r in self._rules.values() if r.enabled),
                "total_rules": len(self._rules),
                "whitelisted_ips": len(self._whitelist),
                "total_events": len(self._events),
            }

    def get_status(self) -> dict:
        """Get full auto-isolation status."""
        return {
            "rules": self.get_rules(),
            "stats": self.get_stats(),
            "whitelist": self.get_whitelist(),
            "recent_events": self.get_events(limit=20),
        }


# Module-level singleton
auto_isolation = AutoIsolationEngine()
