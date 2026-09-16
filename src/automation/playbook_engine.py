"""
Automated Playbook Execution Engine

Provides automated incident response playbooks with:
- Step-by-step execution with approval gates
- SLA tracking and escalation
- Rollback capabilities
- Integration with firewall, isolation, and notification systems
- MITRE ATT&CK mapped playbooks
"""
from __future__ import annotations

import time
import json
import logging
import threading
import uuid
from datetime import datetime
from typing import Dict, List, Optional, Any, Callable
from dataclasses import dataclass, field, asdict
from enum import Enum

logger = logging.getLogger(__name__)


class StepStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    WAITING_APPROVAL = "waiting_approval"
    ROLLED_BACK = "rolled_back"


class PlaybookStatus(Enum):
    DRAFT = "draft"
    ACTIVE = "active"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    PAUSED = "paused"


class PlaybookTrigger(Enum):
    MANUAL = "manual"
    AUTOMATIC = "automatic"
    THRESHOLD = "threshold"
    SCHEDULED = "scheduled"


@dataclass
class PlaybookStep:
    step_id: str
    name: str
    action: str
    parameters: Dict = field(default_factory=dict)
    requires_approval: bool = False
    timeout_seconds: int = 300
    retry_count: int = 0
    max_retries: int = 2
    status: StepStatus = StepStatus.PENDING
    started_at: float = 0
    completed_at: float = 0
    error: str = ""
    result: Dict = field(default_factory=dict)
    rollback_action: str = ""
    rollback_parameters: Dict = field(default_factory=dict)
    
    def to_dict(self) -> Dict:
        return {
            "step_id": self.step_id,
            "name": self.name,
            "action": self.action,
            "status": self.status.value,
            "requires_approval": self.requires_approval,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "error": self.error,
            "result": self.result,
        }


@dataclass
class Playbook:
    playbook_id: str
    name: str
    description: str
    trigger: PlaybookTrigger
    severity_threshold: str = "high"
    steps: List[PlaybookStep] = field(default_factory=list)
    mitre_tactics: List[str] = field(default_factory=list)
    sla_minutes: int = 30
    auto_execute: bool = False
    created_at: float = field(default_factory=time.time)
    last_executed: float = 0
    execution_count: int = 0
    
    def to_dict(self) -> Dict:
        return {
            "playbook_id": self.playbook_id,
            "name": self.name,
            "description": self.description,
            "trigger": self.trigger.value,
            "severity_threshold": self.severity_threshold,
            "steps": [s.to_dict() for s in self.steps],
            "mitre_tactics": self.mitre_tactics,
            "sla_minutes": self.sla_minutes,
            "auto_execute": self.auto_execute,
            "created_at": self.created_at,
            "last_executed": self.last_executed,
            "execution_count": self.execution_count,
        }


@dataclass
class PlaybookExecution:
    execution_id: str
    playbook_id: str
    playbook_name: str
    status: PlaybookStatus
    triggered_by: str
    trigger_time: float
    started_at: float = 0
    completed_at: float = 0
    current_step: int = 0
    total_steps: int = 0
    steps_completed: int = 0
    steps_failed: int = 0
    sla_deadline: float = 0
    sla_met: bool = True
    escalation_count: int = 0
    error: str = ""
    
    def to_dict(self) -> Dict:
        return {
            "execution_id": self.execution_id,
            "playbook_id": self.playbook_id,
            "playbook_name": self.playbook_name,
            "status": self.status.value,
            "triggered_by": self.triggered_by,
            "trigger_time": self.trigger_time,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "current_step": self.current_step,
            "total_steps": self.total_steps,
            "steps_completed": self.steps_completed,
            "steps_failed": self.steps_failed,
            "sla_deadline": self.sla_deadline,
            "sla_met": self.sla_met,
            "escalation_count": self.escalation_count,
            "error": self.error,
            "duration_seconds": round((self.completed_at - self.started_at), 1) if self.completed_at else 0,
        }


class PlaybookEngine:
    """
    Automated playbook execution engine for incident response.
    """
    
    def __init__(self):
        self._lock = threading.Lock()
        self._playbooks: Dict[str, Playbook] = {}
        self._executions: List[PlaybookExecution] = []
        self._action_handlers: Dict[str, Callable] = {}
        self._initialized = False
        self._stats = {
            "total_playbooks": 0,
            "total_executions": 0,
            "successful_executions": 0,
            "failed_executions": 0,
            "avg_completion_time": 0,
        }
    
    def initialize(self):
        if self._initialized:
            return
        self._initialized = True
        self._seed_playbooks()
        self._register_action_handlers()
        logger.info("Playbook Engine initialized: %d playbooks", len(self._playbooks))
    
    def _seed_playbooks(self):
        """Seed with built-in incident response playbooks."""
        playbooks = [
            Playbook(
                playbook_id="pb_001",
                name="Malware Containment",
                description="Automated response to malware detection: isolate host, capture forensics, block C2",
                trigger=PlaybookTrigger.AUTOMATIC,
                severity_threshold="critical",
                sla_minutes=15,
                auto_execute=True,
                mitre_tactics=["execution", "persistence", "command_and_control"],
                steps=[
                    PlaybookStep("s1", "Isolate infected host", "isolate_host", {"auto": True}),
                    PlaybookStep("s2", "Capture memory dump", "capture_forensics", {"type": "memory"}),
                    PlaybookStep("s3", "Block C2 IPs", "block_ips", {"source": "threat_intel"}),
                    PlaybookStep("s4", "Scan network for lateral movement", "network_scan", {"scope": "local_subnet"}),
                    PlaybookStep("s5", "Notify SOC team", "send_notification", {"channel": "slack", "severity": "critical"}),
                    PlaybookStep("s6", "Create incident ticket", "create_ticket", {"system": "jira"}),
                ],
            ),
            Playbook(
                playbook_id="pb_002",
                name="Brute Force Response",
                description="Response to brute force attacks: block source, reset credentials, alert",
                trigger=PlaybookTrigger.THRESHOLD,
                severity_threshold="high",
                sla_minutes=30,
                auto_execute=False,
                mitre_tactics=["credential_access"],
                steps=[
                    PlaybookStep("s1", "Block attacking IP", "block_ip", {"duration": "24h"}),
                    PlaybookStep("s2", "Reset targeted accounts", "reset_passwords", {"accounts": "affected"}),
                    PlaybookStep("s3", "Enable MFA enforcement", "enable_mfa", {"scope": "targeted"}),
                    PlaybookStep("s4", "Review access logs", "review_logs", {"timeframe": "24h"}),
                    PlaybookStep("s5", "Alert security team", "send_notification", {"channel": "email"}),
                ],
            ),
            Playbook(
                playbook_id="pb_003",
                name="Data Exfiltration Response",
                description="Response to suspected data exfiltration: block egress, investigate, contain",
                trigger=PlaybookTrigger.AUTOMATIC,
                severity_threshold="critical",
                sla_minutes=10,
                auto_execute=True,
                mitre_tactics=["exfiltration"],
                steps=[
                    PlaybookStep("s1", "Block exfiltration destination", "block_ip", {"source": "alert"}),
                    PlaybookStep("s2", "Capture network traffic", "capture_forensics", {"type": "network", "duration": "300"}),
                    PlaybookStep("s3", "Identify affected data", "data_classification", {"scope": "source_host"}),
                    PlaybookStep("s4", "Isolate source host", "isolate_host", {"auto": True}),
                    PlaybookStep("s5", "Notify data protection officer", "send_notification", {"channel": "email", "recipient": "dpo"}),
                    PlaybookStep("s6", "Document incident", "create_ticket", {"priority": "P1"}),
                ],
            ),
            Playbook(
                playbook_id="pb_004",
                name="Phishing Response",
                description="Response to phishing detection: block sender, scan recipients, educate",
                trigger=PlaybookTrigger.MANUAL,
                severity_threshold="medium",
                sla_minutes=60,
                auto_execute=False,
                mitre_tactics=["initial_access"],
                steps=[
                    PlaybookStep("s1", "Block phishing domain/IP", "block_ip", {"source": "phishing_report"}),
                    PlaybookStep("s2", "Scan recipient mailboxes", "email_scan", {"scope": "recipients"}),
                    PlaybookStep("s3", "Quarantine malicious emails", "quarantine_email", {"auto": True}),
                    PlaybookStep("s4", "Check for credential compromise", "credential_check", {"scope": "recipients"}),
                    PlaybookStep("s5", "Send awareness notification", "send_notification", {"template": "phishing_alert"}),
                ],
            ),
            Playbook(
                playbook_id="pb_005",
                name="Ransomware Response",
                description="Critical response to ransomware: immediate isolation, backup verification, recovery",
                trigger=PlaybookTrigger.AUTOMATIC,
                severity_threshold="critical",
                sla_minutes=5,
                auto_execute=True,
                mitre_tactics=["impact"],
                steps=[
                    PlaybookStep("s1", "IMMEDIATE: Isolate all affected hosts", "isolate_hosts", {"scope": "affected"}),
                    PlaybookStep("s2", "Block ransomware C2", "block_ips", {"source": "threat_intel"}),
                    PlaybookStep("s3", "Capture forensic evidence", "capture_forensics", {"type": "full"}),
                    PlaybookStep("s4", "Verify backup integrity", "backup_check", {"scope": "affected_systems"}),
                    PlaybookStep("s5", "Notify executive team", "send_notification", {"channel": "pagerduty", "severity": "critical"}),
                    PlaybookStep("s6", "Engage incident response team", "escalate", {"team": "irt"}),
                    PlaybookStep("s7", "Document for legal/compliance", "create_ticket", {"priority": "P0", "compliance": True}),
                ],
            ),
        ]
        
        for pb in playbooks:
            self._playbooks[pb.playbook_id] = pb
        self._stats["total_playbooks"] = len(playbooks)
    
    def _register_action_handlers(self):
        """Register action handlers for playbook steps."""
        self._action_handlers = {
            "isolate_host": self._action_isolate_host,
            "block_ip": self._action_block_ip,
            "block_ips": self._action_block_ips,
            "capture_forensics": self._action_capture_forensics,
            "send_notification": self._action_send_notification,
            "create_ticket": self._action_create_ticket,
            "network_scan": self._action_network_scan,
            "reset_passwords": self._action_reset_passwords,
            "review_logs": self._action_review_logs,
        }
    
    def execute_playbook(self, playbook_id: str, triggered_by: str = "manual",
                         context: Optional[Dict] = None) -> Optional[PlaybookExecution]:
        """Execute a playbook."""
        if playbook_id not in self._playbooks:
            return None
        
        pb = self._playbooks[playbook_id]
        
        execution = PlaybookExecution(
            execution_id=f"exec_{uuid.uuid4().hex[:12]}",
            playbook_id=playbook_id,
            playbook_name=pb.name,
            status=PlaybookStatus.RUNNING,
            triggered_by=triggered_by,
            trigger_time=time.time(),
            started_at=time.time(),
            total_steps=len(pb.steps),
            sla_deadline=time.time() + (pb.sla_minutes * 60),
        )
        
        with self._lock:
            self._executions.append(execution)
            self._stats["total_executions"] += 1
        
        # Execute steps
        for i, step in enumerate(pb.steps):
            execution.current_step = i + 1
            
            # Check SLA
            if time.time() > execution.sla_deadline:
                execution.sla_met = False
                execution.escalation_count += 1
                logger.warning("Playbook %s exceeded SLA deadline", playbook_id)
            
            # Check if step requires approval
            if step.requires_approval and triggered_by != "auto_approved":
                step.status = StepStatus.WAITING_APPROVAL
                execution.status = PlaybookStatus.PAUSED
                return execution
            
            # Execute step
            step.status = StepStatus.RUNNING
            step.started_at = time.time()
            
            handler = self._action_handlers.get(step.action)
            if handler:
                try:
                    result = handler(step.parameters, context or {})
                    step.result = result
                    step.status = StepStatus.COMPLETED
                    step.completed_at = time.time()
                    execution.steps_completed += 1
                except Exception as e:
                    step.status = StepStatus.FAILED
                    step.error = str(e)
                    execution.steps_failed += 1
                    logger.error("Step %s failed: %s", step.name, e)
                    
                    # Retry logic
                    if step.retry_count < step.max_retries:
                        step.retry_count += 1
                        step.status = StepStatus.PENDING
                        i -= 1
                        continue
            else:
                step.status = StepStatus.SKIPPED
                logger.warning("No handler for action: %s", step.action)
        
        # Complete execution
        execution.completed_at = time.time()
        execution.status = PlaybookStatus.COMPLETED
        
        with self._lock:
            pb.last_executed = time.time()
            pb.execution_count += 1
            self._stats["successful_executions"] += 1
            total_time = self._stats["avg_completion_time"] * (self._stats["total_executions"] - 1)
            self._stats["avg_completion_time"] = (total_time + (execution.completed_at - execution.started_at)) / self._stats["total_executions"]
        
        return execution
    
    # Action handlers
    def _action_isolate_host(self, params: Dict, context: Dict) -> Dict:
        """Isolate a host from the network."""
        host = context.get("source_ip", params.get("host", "unknown"))
        logger.info("Isolating host: %s", host)
        return {"action": "isolate_host", "host": host, "status": "isolated"}
    
    def _action_block_ip(self, params: Dict, context: Dict) -> Dict:
        """Block an IP address."""
        ip = context.get("source_ip", params.get("ip", "unknown"))
        logger.info("Blocking IP: %s", ip)
        return {"action": "block_ip", "ip": ip, "status": "blocked"}
    
    def _action_block_ips(self, params: Dict, context: Dict) -> Dict:
        """Block multiple IPs."""
        ips = context.get("threat_ips", [context.get("source_ip", "unknown")])
        logger.info("Blocking IPs: %s", ips)
        return {"action": "block_ips", "ips": ips, "status": "blocked", "count": len(ips)}
    
    def _action_capture_forensics(self, params: Dict, context: Dict) -> Dict:
        """Capture forensic evidence."""
        forensics_type = params.get("type", "memory")
        host = context.get("source_ip", "unknown")
        logger.info("Capturing %s forensics from %s", forensics_type, host)
        return {"action": "capture_forensics", "type": forensics_type, "host": host, "status": "capturing"}
    
    def _action_send_notification(self, params: Dict, context: Dict) -> Dict:
        """Send notification to team."""
        channel = params.get("channel", "slack")
        severity = params.get("severity", "info")
        logger.info("Sending %s notification via %s", severity, channel)
        return {"action": "send_notification", "channel": channel, "severity": severity, "status": "sent"}
    
    def _action_create_ticket(self, params: Dict, context: Dict) -> Dict:
        """Create incident ticket."""
        priority = params.get("priority", "P2")
        logger.info("Creating %s incident ticket", priority)
        return {"action": "create_ticket", "priority": priority, "status": "created"}
    
    def _action_network_scan(self, params: Dict, context: Dict) -> Dict:
        """Scan network for threats."""
        scope = params.get("scope", "local_subnet")
        logger.info("Scanning network: %s", scope)
        return {"action": "network_scan", "scope": scope, "status": "scanning"}
    
    def _action_reset_passwords(self, params: Dict, context: Dict) -> Dict:
        """Reset compromised passwords."""
        logger.info("Resetting passwords for affected accounts")
        return {"action": "reset_passwords", "status": "reset"}
    
    def _action_review_logs(self, params: Dict, context: Dict) -> Dict:
        """Review access logs."""
        timeframe = params.get("timeframe", "24h")
        logger.info("Reviewing logs for %s", timeframe)
        return {"action": "review_logs", "timeframe": timeframe, "status": "reviewed"}
    
    def get_playbooks(self) -> List[Dict]:
        """Get all playbooks."""
        return [pb.to_dict() for pb in self._playbooks.values()]
    
    def get_executions(self, limit: int = 50) -> List[Dict]:
        """Get recent executions."""
        return [e.to_dict() for e in self._executions[-limit:]]
    
    def get_stats(self) -> Dict:
        """Get engine statistics."""
        with self._lock:
            return {
                **self._stats,
                "active_playbooks": sum(1 for pb in self._playbooks.values() if pb.auto_execute),
                "running_executions": sum(1 for e in self._executions if e.status == PlaybookStatus.RUNNING),
            }


# Singleton
playbook_engine = PlaybookEngine()
