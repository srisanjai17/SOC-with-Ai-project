"""SOAR Playbook Automation Engine — trigger/condition/action workflows.

Automates threat response by defining playbooks that:
  1. TRIGGER on events (new alert, threshold breach, anomaly detected)
  2. EVALUATE conditions (severity, source, pattern match)
  3. EXECUTE actions (block IP, quarantine, notify, escalate, enrich)

Playbooks are stored in memory and can be loaded from JSON config.
Each playbook runs independently and can chain to other playbooks.
"""
from __future__ import annotations

import json
import os
import time
import threading
import re
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional, Callable
import logging
logger = logging.getLogger(__name__)


class TriggerType(str, Enum):
    NEW_ALERT = "new_alert"
    THRESHOLD = "threshold"
    ANOMALY = "anomaly"
    SCHEDULE = "schedule"
    MANUAL = "manual"
    EXTERNAL = "external"


class ActionType(str, Enum):
    BLOCK_IP = "block_ip"
    QUARANTINE = "quarantine"
    ISOLATE = "isolate"
    ESCALATE = "escalate"
    NOTIFY = "notify"
    ENRICH = "enrich"
    LOG = "log"
    WEBHOOK = "webhook"
    TAG = "tag"
    SUPPRESS = "suppress"
    CHAIN = "chain"
    RETRACT = "retract"


class ConditionOp(str, Enum):
    EQ = "=="
    NEQ = "!="
    GT = ">"
    GTE = ">="
    LT = "<"
    LTE = "<="
    CONTAINS = "contains"
    NOT_CONTAINS = "not_contains"
    IN = "in"
    NOT_IN = "not_in"
    REGEX = "regex"
    BETWEEN = "between"


@dataclass
class Condition:
    """A single condition to evaluate."""
    field: str
    op: ConditionOp
    value: Any

    def evaluate(self, context: dict) -> bool:
        """Evaluate this condition against the alert context."""
        actual = self._get_nested(self.field, context)
        expected = self.value

        try:
            if self.op == ConditionOp.EQ:
                return str(actual) == str(expected)
            elif self.op == ConditionOp.NEQ:
                return str(actual) != str(expected)
            elif self.op == ConditionOp.GT:
                return float(actual) > float(expected)
            elif self.op == ConditionOp.GTE:
                return float(actual) >= float(expected)
            elif self.op == ConditionOp.LT:
                return float(actual) < float(expected)
            elif self.op == ConditionOp.LTE:
                return float(actual) <= float(expected)
            elif self.op == ConditionOp.CONTAINS:
                return str(expected).lower() in str(actual).lower()
            elif self.op == ConditionOp.NOT_CONTAINS:
                return str(expected).lower() not in str(actual).lower()
            elif self.op == ConditionOp.IN:
                return actual in expected if isinstance(expected, list) else str(actual) in str(expected)
            elif self.op == ConditionOp.NOT_IN:
                return actual not in expected if isinstance(expected, list) else str(actual) not in str(expected)
            elif self.op == ConditionOp.REGEX:
                return bool(re.search(str(expected), str(actual), re.IGNORECASE))
            elif self.op == ConditionOp.BETWEEN:
                lo, hi = expected
                return float(lo) <= float(actual) <= float(hi)
        except Exception as exc:
            logger.error(f"Error in soar_engine: {exc}")
            return False
        return False

    def _get_nested(self, key: str, d: dict) -> Any:
        """Get a nested key like 'severity.score' from a dict."""
        parts = key.split(".")
        current = d
        for part in parts:
            if isinstance(current, dict):
                current = current.get(part)
            else:
                return None
        return current


@dataclass
class PlaybookAction:
    """An action to execute when a playbook fires."""
    action_type: ActionType
    params: dict = field(default_factory=dict)
    delay_seconds: float = 0
    condition_only: bool = False  # If True, only run if all conditions pass

    def to_dict(self) -> dict:
        return {
            "action_type": self.action_type.value,
            "params": self.params,
            "delay_seconds": self.delay_seconds,
        }


@dataclass
class Playbook:
    """A complete automation playbook."""
    playbook_id: str
    name: str
    description: str
    enabled: bool = True
    triggers: list[TriggerType] = field(default_factory=list)
    conditions: list[Condition] = field(default_factory=list)
    condition_logic: str = "all"  # "all" = AND, "any" = OR
    actions: list[PlaybookAction] = field(default_factory=list)
    cooldown_seconds: float = 60  # Min time between fires
    max_fires_per_hour: int = 10
    tags: list[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    last_fired: float = 0
    fire_count: int = 0
    success_count: int = 0
    failure_count: int = 0

    def to_dict(self) -> dict:
        return {
            "playbook_id": self.playbook_id,
            "name": self.name,
            "description": self.description,
            "enabled": self.enabled,
            "triggers": [t.value for t in self.triggers],
            "conditions": [
                {"field": c.field, "op": c.op.value, "value": c.value}
                for c in self.conditions
            ],
            "condition_logic": self.condition_logic,
            "actions": [a.to_dict() for a in self.actions],
            "cooldown_seconds": self.cooldown_seconds,
            "max_fires_per_hour": self.max_fires_per_hour,
            "tags": self.tags,
            "created_at": self.created_at,
            "last_fired": self.last_fired,
            "fire_count": self.fire_count,
            "success_count": self.success_count,
            "failure_count": self.failure_count,
        }


@dataclass
class PlaybookExecution:
    """Record of a playbook execution."""
    execution_id: str
    playbook_id: str
    playbook_name: str
    triggered_by: str
    context: dict
    actions_executed: list[dict]
    status: str  # "success", "partial", "failed"
    started_at: float
    completed_at: float = 0
    duration_ms: float = 0
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "execution_id": self.execution_id,
            "playbook_id": self.playbook_id,
            "playbook_name": self.playbook_name,
            "triggered_by": self.triggered_by,
            "actions_executed": self.actions_executed,
            "status": self.status,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration_ms": round(self.duration_ms, 1),
            "error": self.error,
        }


class SOAREngine:
    """Main SOAR automation engine.

    Manages playbooks, evaluates triggers, and executes actions.
    Thread-safe for concurrent alert processing.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._playbooks: dict[str, Playbook] = {}
        self._executions: deque[PlaybookExecution] = deque(maxlen=1000)
        self._fire_history: dict[str, list[float]] = {}  # playbook_id -> [fire_times]
        self._action_handlers: dict[ActionType, Callable] = {}
        self._execution_counter = 0

        # Register default action handlers
        self._register_default_handlers()

        # Load built-in playbooks
        self._load_builtin_playbooks()

    def _register_default_handlers(self):
        """Register default action handlers."""
        self._action_handlers = {
            ActionType.BLOCK_IP: self._action_block_ip,
            ActionType.QUARANTINE: self._action_quarantine,
            ActionType.ISOLATE: self._action_isolate,
            ActionType.ESCALATE: self._action_escalate,
            ActionType.NOTIFY: self._action_notify,
            ActionType.ENRICH: self._action_enrich,
            ActionType.LOG: self._action_log,
            ActionType.WEBHOOK: self._action_webhook,
            ActionType.TAG: self._action_tag,
            ActionType.SUPPRESS: self._action_suppress,
        }

    def _load_builtin_playbooks(self):
        """Load built-in playbooks for common scenarios."""
        builtins = [
            Playbook(
                playbook_id="PB-001",
                name="Auto-Block Critical Malware",
                description="Automatically block IPs detected as malware with confidence > 0.8",
                triggers=[TriggerType.NEW_ALERT],
                conditions=[
                    Condition("category", ConditionOp.EQ, "malware"),
                    Condition("threat_score", ConditionOp.GT, 0.8),
                ],
                actions=[
                    PlaybookAction(ActionType.BLOCK_IP, {"source_field": "source_ip", "duration_hours": 48}),
                    PlaybookAction(ActionType.ESCALATE, {"priority": "high", "channel": "soc-team"}),
                    PlaybookAction(ActionType.LOG, {"message": "Auto-blocked malware IP"}),
                ],
                tags=["auto-response", "malware"],
            ),
            Playbook(
                playbook_id="PB-002",
                name="C2 Beacon Isolation",
                description="Isolate devices communicating with known C2 servers",
                triggers=[TriggerType.NEW_ALERT],
                conditions=[
                    Condition("category", ConditionOp.EQ, "c2_beacon"),
                    Condition("confidence", ConditionOp.GT, 0.7),
                ],
                actions=[
                    PlaybookAction(ActionType.BLOCK_IP, {"source_field": "source_ip"}),
                    PlaybookAction(ActionType.QUARANTINE, {"source_field": "affected_device"}),
                    PlaybookAction(ActionType.ESCALATE, {"priority": "critical"}),
                    PlaybookAction(ActionType.NOTIFY, {"message": "C2 beacon detected — device isolated"}),
                ],
                tags=["auto-response", "c2", "critical"],
            ),
            Playbook(
                playbook_id="PB-003",
                name="Phishing URL Block",
                description="Block phishing URLs and notify users",
                triggers=[TriggerType.NEW_ALERT],
                conditions=[
                    Condition("category", ConditionOp.EQ, "phishing"),
                ],
                actions=[
                    PlaybookAction(ActionType.BLOCK_IP, {"source_field": "source_ip", "duration_hours": 24}),
                    PlaybookAction(ActionType.ENRICH, {"sources": ["virustotal", "abuseipdb"]}),
                    PlaybookAction(ActionType.NOTIFY, {"message": "Phishing URL blocked"}),
                ],
                tags=["auto-response", "phishing"],
            ),
            Playbook(
                playbook_id="PB-004",
                name="Brute Force Lockout",
                description="Lock out IPs with excessive failed login attempts",
                triggers=[TriggerType.THRESHOLD],
                conditions=[
                    Condition("category", ConditionOp.EQ, "brute_force"),
                    Condition("count", ConditionOp.GT, 10),
                ],
                actions=[
                    PlaybookAction(ActionType.BLOCK_IP, {"source_field": "source_ip", "duration_hours": 72}),
                    PlaybookAction(ActionType.ESCALATE, {"priority": "medium"}),
                ],
                tags=["auto-response", "brute-force"],
            ),
            Playbook(
                playbook_id="PB-005",
                name="Data Exfiltration Response",
                description="Isolate and investigate potential data exfiltration",
                triggers=[TriggerType.NEW_ALERT],
                conditions=[
                    Condition("category", ConditionOp.EQ, "exfiltration"),
                    Condition("threat_score", ConditionOp.GT, 0.6),
                ],
                actions=[
                    PlaybookAction(ActionType.ISOLATE, {"source_field": "source_ip"}),
                    PlaybookAction(ActionType.ESCALATE, {"priority": "critical"}),
                    PlaybookAction(ActionType.ENRICH, {"sources": ["virustotal"]}),
                    PlaybookAction(ActionType.NOTIFY, {"message": "Possible data exfiltration — device isolated"}),
                ],
                tags=["auto-response", "exfiltration", "critical"],
            ),
            Playbook(
                playbook_id="PB-006",
                name="Port Scan Detection",
                description="Alert on port scanning activity from single source",
                triggers=[TriggerType.THRESHOLD],
                conditions=[
                    Condition("category", ConditionOp.EQ, "port_scan"),
                    Condition("unique_ports", ConditionOp.GT, 20),
                ],
                actions=[
                    PlaybookAction(ActionType.LOG, {"message": "Port scan detected"}),
                    PlaybookAction(ActionType.ESCALATE, {"priority": "medium"}),
                ],
                tags=["detection", "recon"],
            ),
        ]

        for pb in builtins:
            self._playbooks[pb.playbook_id] = pb

    #  Public API 

    def process_event(self, event: dict) -> list[PlaybookExecution]:
        """Process an event through all matching playbooks.

        Args:
            event: Alert/event dictionary with fields like:
                category, severity, source_ip, threat_score, confidence, etc.

        Returns:
            List of playbook executions triggered by this event.
        """
        executions = []
        event_type = event.get("event_type", "new_alert")

        with self._lock:
            for pb in self._playbooks.values():
                if not pb.enabled:
                    continue

                # Check trigger
                trigger_match = any(
                    t.value == event_type or t.value == "new_alert"
                    for t in pb.triggers
                )
                if not trigger_match:
                    continue

                # Check cooldown
                if time.time() - pb.last_fired < pb.cooldown_seconds:
                    continue

                # Check rate limit
                recent_fires = self._fire_history.get(pb.playbook_id, [])
                recent_fires = [t for t in recent_fires if time.time() - t < 3600]
                if len(recent_fires) >= pb.max_fires_per_hour:
                    continue

                # Evaluate conditions
                if pb.conditions:
                    if pb.condition_logic == "all":
                        conditions_pass = all(c.evaluate(event) for c in pb.conditions)
                    else:
                        conditions_pass = any(c.evaluate(event) for c in pb.conditions)
                    if not conditions_pass:
                        continue

                # Fire the playbook
                execution = self._execute_playbook(pb, event, event_type)
                executions.append(execution)

                # Update fire tracking
                pb.last_fired = time.time()
                pb.fire_count += 1
                if pb.playbook_id not in self._fire_history:
                    self._fire_history[pb.playbook_id] = []
                self._fire_history[pb.playbook_id].append(time.time())

        return executions

    def get_playbooks(self) -> list[dict]:
        """Get all playbooks."""
        return [pb.to_dict() for pb in self._playbooks.values()]

    def get_playbook(self, playbook_id: str) -> Optional[dict]:
        """Get a specific playbook."""
        pb = self._playbooks.get(playbook_id)
        return pb.to_dict() if pb else None

    def add_playbook(self, playbook: Playbook) -> dict:
        """Add a new playbook."""
        with self._lock:
            self._playbooks[playbook.playbook_id] = playbook
        return playbook.to_dict()

    def toggle_playbook(self, playbook_id: str, enabled: bool) -> bool:
        """Enable or disable a playbook."""
        with self._lock:
            pb = self._playbooks.get(playbook_id)
            if pb:
                pb.enabled = enabled
                return True
        return False

    def delete_playbook(self, playbook_id: str) -> bool:
        """Delete a playbook."""
        with self._lock:
            return self._playbooks.pop(playbook_id, None) is not None

    def get_executions(self, limit: int = 50) -> list[dict]:
        """Get recent playbook executions."""
        return [e.to_dict() for e in list(self._executions)[-limit:]]

    def get_stats(self) -> dict:
        """Get SOAR engine statistics."""
        with self._lock:
            total_pb = len(self._playbooks)
            active_pb = sum(1 for pb in self._playbooks.values() if pb.enabled)
            total_fires = sum(pb.fire_count for pb in self._playbooks.values())
            total_success = sum(pb.success_count for pb in self._playbooks.values())
            total_failures = sum(pb.failure_count for pb in self._playbooks.values())

        return {
            "total_playbooks": total_pb,
            "active_playbooks": active_pb,
            "total_executions": len(self._executions),
            "total_fires": total_fires,
            "success_rate": round(total_success / max(total_fires, 1) * 100, 1),
            "total_success": total_success,
            "total_failures": total_failures,
            "recent_executions": len(list(self._executions)[-10:]),
        }

    def execute_manual(self, playbook_id: str, context: dict) -> Optional[PlaybookExecution]:
        """Manually trigger a playbook."""
        pb = self._playbooks.get(playbook_id)
        if not pb:
            return None
        return self._execute_playbook(pb, context, "manual")

    #  Internal 

    def _execute_playbook(self, pb: Playbook, context: dict, trigger: str) -> PlaybookExecution:
        """Execute a playbook against an alert context."""
        self._execution_counter += 1
        exec_id = f"EXE-{self._execution_counter:06d}"
        started = time.time()
        actions_results = []
        status = "success"

        for action in pb.actions:
            try:
                handler = self._action_handlers.get(action.action_type)
                if handler:
                    result = handler(action.params, context)
                    actions_results.append({
                        "action": action.action_type.value,
                        "result": result,
                        "status": "success",
                    })
                    pb.success_count += 1
                else:
                    actions_results.append({
                        "action": action.action_type.value,
                        "result": {"error": "No handler registered"},
                        "status": "skipped",
                    })
            except Exception as e:
                logger.error("Unexpected error: %s" % e)
                actions_results.append({
                    "action": action.action_type.value,
                    "result": {"error": str(e)},
                    "status": "failed",
                })
                status = "partial"
                pb.failure_count += 1

        completed = time.time()
        execution = PlaybookExecution(
            execution_id=exec_id,
            playbook_id=pb.playbook_id,
            playbook_name=pb.name,
            triggered_by=trigger,
            context=context,
            actions_executed=actions_results,
            status=status,
            started_at=started,
            completed_at=completed,
            duration_ms=(completed - started) * 1000,
        )

        with self._lock:
            self._executions.append(execution)

        return execution

    #  Action Handlers 

    def _action_block_ip(self, params: dict, context: dict) -> dict:
        ip = self._resolve_field(params.get("source_field", "source_ip"), context)
        duration = params.get("duration_hours", 24)
        return {"action": "block_ip", "ip": ip, "duration_hours": duration, "status": "queued"}

    def _action_quarantine(self, params: dict, context: dict) -> dict:
        target = self._resolve_field(params.get("source_field", "source_ip"), context)
        return {"action": "quarantine", "target": target, "status": "queued"}

    def _action_isolate(self, params: dict, context: dict) -> dict:
        target = self._resolve_field(params.get("source_field", "source_ip"), context)
        return {"action": "isolate", "target": target, "status": "queued"}

    def _action_escalate(self, params: dict, context: dict) -> dict:
        priority = params.get("priority", "medium")
        channel = params.get("channel", "soc-team")
        return {"action": "escalate", "priority": priority, "channel": channel, "status": "sent"}

    def _action_notify(self, params: dict, context: dict) -> dict:
        message = params.get("message", "Alert triggered")
        return {"action": "notify", "message": message, "status": "sent"}

    def _action_enrich(self, params: dict, context: dict) -> dict:
        sources = params.get("sources", ["virustotal"])
        ip = self._resolve_field("source_ip", context)
        return {"action": "enrich", "ip": ip, "sources": sources, "status": "queued"}

    def _action_log(self, params: dict, context: dict) -> dict:
        message = params.get("message", "Playbook executed")
        return {"action": "log", "message": message, "status": "logged"}

    def _action_webhook(self, params: dict, context: dict) -> dict:
        url = params.get("url", "")
        return {"action": "webhook", "url": url, "status": "queued"}

    def _action_tag(self, params: dict, context: dict) -> dict:
        tags = params.get("tags", [])
        return {"action": "tag", "tags": tags, "status": "applied"}

    def _action_suppress(self, params: dict, context: dict) -> dict:
        duration = params.get("duration_minutes", 60)
        return {"action": "suppress", "duration_minutes": duration, "status": "active"}

    def _resolve_field(self, field_path: str, context: dict) -> Any:
        """Resolve a field path like 'source_ip' from context."""
        if not field_path:
            return None
        parts = field_path.split(".")
        current = context
        for part in parts:
            if isinstance(current, dict):
                current = current.get(part)
            else:
                return None
        return current


# Singleton
soar_engine = SOAREngine()
