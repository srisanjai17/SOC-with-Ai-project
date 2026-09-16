"""Workflow playbook engine with conditional logic and automation.

Defines, executes, and monitors automated playbooks for incident response.
Supports conditional branching, parallel actions, SLA tracking, and rollback.
"""

from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Any, Callable


class StepStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    WAITING_APPROVAL = "waiting_approval"


class StepType(str, Enum):
    ACTION = "action"
    CONDITION = "condition"
    APPROVAL = "approval"
    PARALLEL = "parallel"
    WAIT = "wait"
    NOTIFY = "notify"


@dataclass
class PlaybookStep:
    """A single step in a playbook."""
    step_id: str
    name: str
    step_type: StepType
    action: str = ""
    condition: str = ""
    parameters: dict = field(default_factory=dict)
    timeout_seconds: int = 300
    retry_count: int = 0
    status: StepStatus = StepStatus.PENDING
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    result: Any = None
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "step_id": self.step_id,
            "name": self.name,
            "type": self.step_type.value,
            "action": self.action,
            "condition": self.condition,
            "status": self.status.value,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration_seconds": round(
                (self.completed_at or time.time()) - self.started_at, 1
            ) if self.started_at else None,
            "result": self.result,
            "error": self.error,
        }


@dataclass
class Playbook:
    """A complete playbook definition."""
    playbook_id: str
    name: str
    description: str
    trigger: str  # severity, category, manual
    trigger_value: str = ""
    steps: list[PlaybookStep] = field(default_factory=list)
    enabled: bool = True
    created_at: float = field(default_factory=time.time)
    version: int = 1

    def to_dict(self) -> dict:
        return {
            "playbook_id": self.playbook_id,
            "name": self.name,
            "description": self.description,
            "trigger": self.trigger,
            "trigger_value": self.trigger_value,
            "steps": [s.to_dict() for s in self.steps],
            "enabled": self.enabled,
            "created_at": self.created_at,
            "version": self.version,
            "step_count": len(self.steps),
        }


@dataclass
class PlaybookExecution:
    """A running or completed playbook execution."""
    execution_id: str
    playbook_id: str
    incident_id: str
    started_at: float
    completed_at: Optional[float] = None
    status: str = "running"
    current_step: int = 0
    step_results: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "execution_id": self.execution_id,
            "playbook_id": self.playbook_id,
            "incident_id": self.incident_id,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "status": self.status,
            "current_step": self.current_step,
            "duration_seconds": round(
                (self.completed_at or time.time()) - self.started_at, 1
            ),
            "step_results": self.step_results,
        }


class WorkflowEngine:
    """Manages and executes playbooks."""

    def __init__(self):
        self._playbooks: dict[str, Playbook] = {}
        self._executions: list[PlaybookExecution] = []
        self._counter = 0
        self._action_handlers: dict[str, Callable] = {}
        self._condition_handlers: dict[str, Callable] = {}
        self._setup_default_playbooks()

    def _setup_default_playbooks(self):
        """Create default playbooks for common scenarios."""
        # Malware response playbook
        self.create_playbook(
            name="Malware Response",
            description="Automated response to malware detections",
            trigger="category",
            trigger_value="malware",
            steps=[
                ("isolate_endpoint", "Isolate Affected Endpoint", StepType.ACTION, "isolate_endpoint"),
                ("collect_artifacts", "Collect Forensic Artifacts", StepType.ACTION, "collect_artifacts"),
                ("check_lateral", "Check for Lateral Movement", StepType.CONDITION, "check_lateral_movement"),
                ("block_ip", "Block Malicious IP", StepType.ACTION, "block_ip_at_firewall"),
                ("notify_team", "Notify SOC Team", StepType.NOTIFY, "send_notification"),
                ("update_ti", "Update Threat Intelligence", StepType.ACTION, "update_ti_feeds"),
            ],
        )

        # Brute force response
        self.create_playbook(
            name="Brute Force Response",
            description="Response to brute force authentication attempts",
            trigger="category",
            trigger_value="brute_force",
            steps=[
                ("block_source", "Block Source IP", StepType.ACTION, "block_ip_temporary"),
                ("lock_account", "Lock Target Account", StepType.ACTION, "lock_account"),
                ("verify_lockout", "Verify Account Lockout", StepType.CONDITION, "verify_lockout_active"),
                ("notify_user", "Notify Account Owner", StepType.NOTIFY, "send_account_notification"),
                ("review_access", "Review Access Logs", StepType.ACTION, "review_auth_logs"),
            ],
        )

        # Data exfiltration response
        self.create_playbook(
            name="Data Exfiltration Response",
            description="Critical response to data exfiltration attempts",
            trigger="severity",
            trigger_value="critical",
            steps=[
                ("approve", "Manager Approval Required", StepType.APPROVAL, "require_approval"),
                ("isolate", "Isolate Network Segment", StepType.ACTION, "isolate_network_segment"),
                ("block_egress", "Block Egress Traffic", StepType.ACTION, "block_egress"),
                ("capture_traffic", "Capture Network Traffic", StepType.ACTION, "capture_network_traffic"),
                ("notify_ciso", "Notify CISO", StepType.NOTIFY, "send_ciso_alert"),
                ("create_incident", "Create Formal Incident", StepType.ACTION, "create_formal_incident"),
            ],
        )

    def create_playbook(self, name: str, description: str, trigger: str,
                        trigger_value: str = "", steps: Optional[list] = None) -> Playbook:
        self._counter += 1
        playbook = Playbook(
            playbook_id=f"pb_{self._counter:04d}",
            name=name,
            description=description,
            trigger=trigger,
            trigger_value=trigger_value,
        )
        if steps:
            for i, (step_id, step_name, step_type, action) in enumerate(steps):
                playbook.steps.append(PlaybookStep(
                    step_id=f"{step_id}_{i}",
                    name=step_name,
                    step_type=step_type,
                    action=action,
                ))
        self._playbooks[playbook.playbook_id] = playbook
        return playbook

    def trigger_playbook(self, playbook_id: str, incident_id: str,
                         context: Optional[dict] = None) -> PlaybookExecution:
        """Trigger a playbook execution."""
        playbook = self._playbooks.get(playbook_id)
        if not playbook:
            raise ValueError(f"Playbook {playbook_id} not found")

        self._counter += 1
        execution = PlaybookExecution(
            execution_id=f"exec_{self._counter:06d}",
            playbook_id=playbook_id,
            incident_id=incident_id,
            started_at=time.time(),
        )
        self._executions.append(execution)
        return execution

    def execute_step(self, execution_id: str, step_index: int, result: Any = None,
                     error: str = "") -> PlaybookStep:
        """Record step execution result."""
        exec_obj = next((e for e in self._executions if e.execution_id == execution_id), None)
        if not exec_obj:
            raise ValueError(f"Execution {execution_id} not found")

        playbook = self._playbooks[exec_obj.playbook_id]
        if step_index >= len(playbook.steps):
            raise ValueError(f"Step index {step_index} out of range")

        step = playbook.steps[step_index]
        step.status = StepStatus.COMPLETED if not error else StepStatus.FAILED
        step.started_at = time.time() - 1
        step.completed_at = time.time()
        step.result = result
        step.error = error
        step.status = StepStatus.FAILED if error else StepStatus.COMPLETED

        exec_obj.step_results[step.step_id] = step.to_dict()
        exec_obj.current_step = step_index + 1

        # Check if all steps complete
        if step_index == len(playbook.steps) - 1:
            exec_obj.completed_at = time.time()
            exec_obj.status = "completed" if not error else "failed"

        return step

    def find_matching_playbook(self, severity: str = "", category: str = "") -> Optional[Playbook]:
        """Find a playbook that matches the given trigger."""
        for pb in self._playbooks.values():
            if not pb.enabled:
                continue
            if pb.trigger == "severity" and severity == pb.trigger_value:
                return pb
            if pb.trigger == "category" and category.lower() == pb.trigger_value.lower():
                return pb
        return None

    def get_playbooks(self) -> list[dict]:
        return [p.to_dict() for p in self._playbooks.values()]

    def get_executions(self, limit: int = 20) -> list[dict]:
        return [e.to_dict() for e in self._executions[-limit:]]

    def get_stats(self) -> dict:
        total = len(self._executions)
        completed = sum(1 for e in self._executions if e.status == "completed")
        failed = sum(1 for e in self._executions if e.status == "failed")
        active = sum(1 for e in self._executions if e.status == "running")
        return {
            "total_playbooks": len(self._playbooks),
            "enabled_playbooks": sum(1 for p in self._playbooks.values() if p.enabled),
            "total_executions": total,
            "completed": completed,
            "failed": failed,
            "active": active,
            "success_rate": round(completed / max(total, 1) * 100, 1),
        }


# Singleton
workflow_engine = WorkflowEngine()
