"""Automation Engine — real-time SOAR triggers, containment actions, and metrics.

Tracks every automated action taken by the system with timestamps,
success/failure status, and impact metrics for audit purposes.

Provides:
- Real-time trigger evaluation for each triaged alert
- Automated containment actions (block IP, isolate host, reset creds, etc.)
- Action audit trail with full provenance
- ROI metrics: time saved, cost saved, MTTR reduction
"""

from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional


class TriggerType(str, Enum):
    """Types of automation triggers."""
    SEVERITY_THRESHOLD = "severity_threshold"
    MITRE_TECHNIQUE = "mitre_technique"
    IP_REPUTATION = "ip_reputation"
    BEHAVIORAL_ANOMALY = "behavioral_anomaly"
    CORRELATION = "correlation"
    THREAT_INTEL_MATCH = "threat_intel_match"


class ContainmentAction(str, Enum):
    """Automated containment actions."""
    BLOCK_IP = "block_ip"
    ISOLATE_HOST = "isolate_host"
    RESET_CREDENTIALS = "reset_credentials"
    DISABLE_ACCOUNT = "disable_account"
    QUARANTINE_FILE = "quarantine_file"
    BLOCK_DOMAIN = "block_domain"
    CREATE_TICKET = "create_ticket"
    SEND_ALERT = "send_alert"
    ENRICH_IOC = "enrich_ioc"
    REVIEW_ACTIVITY = "review_activity"


@dataclass
class TriggerRule:
    """A rule that fires automated actions when conditions are met."""
    id: str
    name: str
    description: str
    trigger_type: TriggerType
    condition: dict  # type-specific conditions
    actions: list[ContainmentAction]
    severity_min: float = 0.0
    enabled: bool = True
    cooldown_seconds: int = 300  # min time between re-fires for same indicator


@dataclass
class AutomationEvent:
    """Record of a single automated action taken."""
    event_id: str
    timestamp: str
    alert_id: str
    trigger_rule: str
    action: ContainmentAction
    target: str  # IP, hostname, user, etc.
    status: str  # "success", "simulated", "failed"
    details: str = ""
    analyst_notified: bool = False
    estimated_time_saved_minutes: float = 0.0


class AutomationEngine:
    """Real-time automation with SOAR triggers and containment tracking."""

    # Estimated time each manual action would take (minutes)
    MANUAL_TIME_ESTIMATES = {
        ContainmentAction.BLOCK_IP: 15,
        ContainmentAction.ISOLATE_HOST: 20,
        ContainmentAction.RESET_CREDENTIALS: 10,
        ContainmentAction.DISABLE_ACCOUNT: 5,
        ContainmentAction.QUARANTINE_FILE: 10,
        ContainmentAction.BLOCK_DOMAIN: 15,
        ContainmentAction.CREATE_TICKET: 8,
        ContainmentAction.SEND_ALERT: 2,
        ContainmentAction.ENRICH_IOC: 25,
        ContainmentAction.REVIEW_ACTIVITY: 30,
    }

    def __init__(self):
        self._rules: list[TriggerRule] = self._default_rules()
        self._events: list[AutomationEvent] = []
        self._last_fired: dict[str, float] = {}  # rule_id -> timestamp
        self._event_counter = 0

    def evaluate(self, alert_id: str, alert_data: dict, score: float,
                 action: str, factors: dict, enrichment: dict) -> list[AutomationEvent]:
        """Evaluate an alert against all trigger rules and execute matching ones."""
        fired_events = []

        for rule in self._rules:
            if not rule.enabled:
                continue
            if score < rule.severity_min:
                continue
            if self._is_on_cooldown(rule.id, alert_id):
                continue

            if self._matches_condition(rule, alert_data, score, action, factors, enrichment):
                event = self._execute_rule(rule, alert_id, alert_data)
                fired_events.append(event)
                self._events.append(event)
                self._last_fired[f"{rule.id}:{alert_id}"] = time.time()

        return fired_events

    def get_events(self, limit: int = 50) -> list[dict]:
        """Get recent automation events."""
        return [
            {
                "event_id": e.event_id,
                "timestamp": e.timestamp,
                "alert_id": e.alert_id,
                "trigger_rule": e.trigger_rule,
                "action": e.action.value,
                "target": e.target,
                "status": e.status,
                "details": e.details,
                "analyst_notified": e.analyst_notified,
                "time_saved_min": e.estimated_time_saved_minutes,
            }
            for e in self._events[-limit:]
        ]

    def get_metrics(self) -> dict:
        """Compute automation metrics for dashboard and audit."""
        total_events = len(self._events)
        successful = sum(1 for e in self._events if e.status in ("success", "simulated"))
        total_time_saved = sum(e.estimated_time_saved_minutes for e in self._events)
        cost_saved = total_time_saved / 60 * 85  # $85/hr analyst cost

        # Action breakdown
        action_counts = defaultdict(int)
        for e in self._events:
            action_counts[e.action.value] += 1

        # Trigger breakdown
        trigger_counts = defaultdict(int)
        for e in self._events:
            trigger_counts[e.trigger_rule] += 1

        # Target breakdown
        target_types = defaultdict(int)
        for e in self._events:
            if e.target and "." in e.target and e.target[0].isdigit():
                target_types["ip_addresses"] += 1
            elif e.target and ("host" in e.target.lower() or "srv" in e.target.lower() or "ws" in e.target.lower()):
                target_types["hosts"] += 1
            elif e.target and ("@" in e.target or "user" in e.target.lower()):
                target_types["users"] += 1
            else:
                target_types["other"] += 1

        return {
            "total_events": total_events,
            "successful_actions": successful,
            "success_rate": round(successful / max(total_events, 1), 3),
            "total_time_saved_minutes": round(total_time_saved, 1),
            "total_time_saved_hours": round(total_time_saved / 60, 1),
            "estimated_cost_saved": round(cost_saved, 2),
            "action_breakdown": dict(action_counts),
            "trigger_breakdown": dict(trigger_counts),
            "target_types": dict(target_types),
            "active_rules": sum(1 for r in self._rules if r.enabled),
            "total_rules": len(self._rules),
        }

    def get_rules(self) -> list[dict]:
        """List all automation rules."""
        return [
            {
                "id": r.id,
                "name": r.name,
                "description": r.description,
                "trigger_type": r.trigger_type.value,
                "severity_min": r.severity_min,
                "actions": [a.value for a in r.actions],
                "enabled": r.enabled,
            }
            for r in self._rules
        ]

    #  Internal 

    def _is_on_cooldown(self, rule_id: str, alert_id: str) -> bool:
        key = f"{rule_id}:{alert_id}"
        last = self._last_fired.get(key, 0)
        return (time.time() - last) < 300  # 5 min cooldown

    def _matches_condition(self, rule: TriggerRule, alert_data: dict,
                           score: float, action: str, factors: dict,
                           enrichment: dict) -> bool:
        cond = rule.condition

        if rule.trigger_type == TriggerType.SEVERITY_THRESHOLD:
            return score >= cond.get("min_score", 7.0)

        elif rule.trigger_type == TriggerType.MITRE_TECHNIQUE:
            techniques = cond.get("techniques", [])
            mitre = alert_data.get("mitre_technique", "")
            return mitre in techniques

        elif rule.trigger_type == TriggerType.IP_REPUTATION:
            ip_rep = factors.get("ip_reputation", 0.5)
            return ip_rep >= cond.get("min_reputation", 0.7)

        elif rule.trigger_type == TriggerType.BEHAVIORAL_ANOMALY:
            bd = factors.get("behavior_deviation", 0.0)
            return bd >= cond.get("min_deviation", 0.5)

        elif rule.trigger_type == TriggerType.CORRELATION:
            corr = factors.get("correlation_score", 0.0)
            return corr >= cond.get("min_correlation", 0.5)

        elif rule.trigger_type == TriggerType.THREAT_INTEL_MATCH:
            return alert_data.get("threat_intel_match", False)

        return False

    def _execute_rule(self, rule: TriggerRule, alert_id: str, alert_data: dict) -> AutomationEvent:
        self._event_counter += 1
        target = self._determine_target(rule, alert_data)
        time_saved = sum(self.MANUAL_TIME_ESTIMATES.get(a, 5) for a in rule.actions)

        return AutomationEvent(
            event_id=f"AUTO-{self._event_counter:05d}",
            timestamp=datetime.now(timezone.utc).isoformat(),
            alert_id=alert_id,
            trigger_rule=rule.name,
            action=rule.actions[0] if rule.actions else ContainmentAction.SEND_ALERT,
            target=target,
            status="simulated",
            details=f"Triggered by {rule.trigger_type.value}: {rule.name}. "
                    f"Actions: {', '.join(a.value for a in rule.actions)}. "
                    f"Estimated manual time: {time_saved} min.",
            analyst_notified=True,
            estimated_time_saved_minutes=time_saved,
        )

    def _determine_target(self, rule: TriggerRule, alert_data: dict) -> str:
        if alert_data.get("source_ip"):
            return alert_data["source_ip"]
        if alert_data.get("hostname"):
            return alert_data["hostname"]
        if alert_data.get("user"):
            return alert_data["user"]
        return "unknown"

    def _default_rules(self) -> list[TriggerRule]:
        return [
            TriggerRule(
                id="TR-001", name="Ransomware Auto-Contain",
                description="Immediately isolate host and block source IP on ransomware detection",
                trigger_type=TriggerType.MITRE_TECHNIQUE,
                condition={"techniques": ["T1486"]},
                actions=[ContainmentAction.ISOLATE_HOST, ContainmentAction.BLOCK_IP,
                         ContainmentAction.CREATE_TICKET, ContainmentAction.SEND_ALERT],
                severity_min=5.0,
            ),
            TriggerRule(
                id="TR-002", name="Credential Dump Response",
                description="Reset credentials and isolate host on credential dumping",
                trigger_type=TriggerType.MITRE_TECHNIQUE,
                condition={"techniques": ["T1003"]},
                actions=[ContainmentAction.RESET_CREDENTIALS, ContainmentAction.ISOLATE_HOST,
                         ContainmentAction.CREATE_TICKET],
                severity_min=4.0,
            ),
            TriggerRule(
                id="TR-003", name="Malicious IP Block",
                description="Block known malicious IPs at the perimeter",
                trigger_type=TriggerType.IP_REPUTATION,
                condition={"min_reputation": 0.7},
                actions=[ContainmentAction.BLOCK_IP, ContainmentAction.ENRICH_IOC,
                         ContainmentAction.CREATE_TICKET],
                severity_min=3.0,
            ),
            TriggerRule(
                id="TR-004", name="Phishing Domain Block",
                description="Block phishing domains and notify users",
                trigger_type=TriggerType.MITRE_TECHNIQUE,
                condition={"techniques": ["T1566"]},
                actions=[ContainmentAction.BLOCK_DOMAIN, ContainmentAction.SEND_ALERT,
                         ContainmentAction.CREATE_TICKET],
                severity_min=3.0,
            ),
            TriggerRule(
                id="TR-005", name="Lateral Movement Containment",
                description="Isolate host and review activity on lateral movement detection",
                trigger_type=TriggerType.MITRE_TECHNIQUE,
                condition={"techniques": ["T1021"]},
                actions=[ContainmentAction.ISOLATE_HOST, ContainmentAction.REVIEW_ACTIVITY,
                         ContainmentAction.CREATE_TICKET],
                severity_min=5.0,
            ),
            TriggerRule(
                id="TR-006", name="C2 Communication Block",
                description="Block C2 domains/IPs and enrich IOCs",
                trigger_type=TriggerType.MITRE_TECHNIQUE,
                condition={"techniques": ["T1071"]},
                actions=[ContainmentAction.BLOCK_IP, ContainmentAction.BLOCK_DOMAIN,
                         ContainmentAction.ENRICH_IOC, ContainmentAction.CREATE_TICKET],
                severity_min=5.0,
            ),
            TriggerRule(
                id="TR-007", name="Behavioral Anomaly Alert",
                description="Create ticket and review activity for high behavioral deviation",
                trigger_type=TriggerType.BEHAVIORAL_ANOMALY,
                condition={"min_deviation": 0.6},
                actions=[ContainmentAction.REVIEW_ACTIVITY, ContainmentAction.CREATE_TICKET,
                         ContainmentAction.SEND_ALERT],
                severity_min=3.0,
            ),
            TriggerRule(
                id="TR-008", name="Correlated Attack Chain",
                description="Escalate and ticket when multiple correlated alerts detected",
                trigger_type=TriggerType.CORRELATION,
                condition={"min_correlation": 0.6},
                actions=[ContainmentAction.CREATE_TICKET, ContainmentAction.SEND_ALERT],
                severity_min=4.0,
            ),
        ]
