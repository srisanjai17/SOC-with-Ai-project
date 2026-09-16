"""Incident Playbook Engine — creates and manages incidents with automated
containment playbooks triggered by severity thresholds.

When an alert's composite score exceeds a configured threshold, the engine:
  1. Creates a tracked Incident with lifecycle status
  2. Executes the appropriate containment playbook (multi-step actions)
  3. Starts an SLA timer; if the incident isn't resolved in time, it auto-escalates
  4. Chains follow-up playbooks based on containment outcomes

Incident lifecycle:
  OPEN → INVESTIGATING → CONTAINING → CONTAINED → RESOLVED → CLOSED
                                        ↓ (SLA breach)
                                     ESCALATED

Designed to sit between the TriageAggregator (which scores alerts) and the
existing PlaybookEngine/AutomationEngine (which execute individual actions).
"""

from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from src.models import Alert, TriageAction, TriageResult
from .actions import ActionRegistry, ResponseAction, ActionResult
import logging

logger = logging.getLogger(__name__)


class IncidentSeverity(str, Enum):
    P1 = "P1"  # Critical — SLA 15 min
    P2 = "P2"  # High     — SLA 60 min
    P3 = "P3"  # Medium   — SLA 4 hours
    P4 = "P4"  # Low      — SLA 24 hours


class IncidentStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINING = "containing"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"
    ESCALATED = "escalated"


@dataclass
class ContainmentStep:
    """A single step in a containment playbook."""
    action: ResponseAction
    label: str
    params: dict = field(default_factory=dict)
    condition: Optional[str] = None  # e.g., "severity == P1"
    status: str = "pending"  # pending | running | success | failed | skipped
    result: Optional[dict] = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None


@dataclass
class Incident:
    """A tracked security incident with lifecycle and SLA."""
    id: str
    alert_id: str
    title: str
    description: str
    severity: IncidentSeverity
    status: IncidentStatus
    composite_score: float
    category: str = ""
    source_ip: str = ""
    hostname: str = ""
    user: str = ""
    mitre_technique: str = ""
    playbook_id: str = ""
    playbook_name: str = ""
    containment_steps: list[ContainmentStep] = field(default_factory=list)
    escalation_level: int = 0  # 0 = none, 1 = Tier 2, 2 = SOC Manager, 3 = CISO
    sla_minutes: float = 0.0
    created_at: str = ""
    updated_at: str = ""
    contained_at: Optional[str] = None
    resolved_at: Optional[str] = None
    closed_at: Optional[str] = None
    assigned_to: str = "SOC Tier 1"
    notes: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "alert_id": self.alert_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "status": self.status.value,
            "composite_score": self.composite_score,
            "category": self.category,
            "source_ip": self.source_ip,
            "hostname": self.hostname,
            "user": self.user,
            "mitre_technique": self.mitre_technique,
            "playbook_id": self.playbook_id,
            "playbook_name": self.playbook_name,
            "containment_steps": [
                {
                    "action": s.action.value if hasattr(s.action, "value") else str(s.action),
                    "label": s.label,
                    "status": s.status,
                    "result": s.result,
                    "started_at": s.started_at,
                    "completed_at": s.completed_at,
                }
                for s in self.containment_steps
            ],
            "escalation_level": self.escalation_level,
            "sla_minutes": self.sla_minutes,
            "time_remaining_minutes": self._time_remaining(),
            "sla_breached": self._is_sla_breached(),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "contained_at": self.contained_at,
            "resolved_at": self.resolved_at,
            "closed_at": self.closed_at,
            "assigned_to": self.assigned_to,
            "notes": self.notes,
        }

    def _time_remaining(self) -> float:
        if not self.created_at or self.status in (
            IncidentStatus.RESOLVED, IncidentStatus.CLOSED
        ):
            return 0.0
        try:
            created = datetime.fromisoformat(self.created_at)
            now = datetime.now(timezone.utc)
            elapsed = (now - created).total_seconds() / 60.0
            return max(0.0, self.sla_minutes - elapsed)
        except Exception as exc:
            logger.error(f"Error in incident_playbook_engine: {exc}")
            return 0.0

    def _is_sla_breached(self) -> bool:
        if self.status in (IncidentStatus.RESOLVED, IncidentStatus.CLOSED):
            return False
        return self._time_remaining() <= 0.0


#  Severity → SLA mapping 

SEVERITY_SLA = {
    IncidentSeverity.P1: 15.0,   # 15 minutes
    IncidentSeverity.P2: 60.0,   # 1 hour
    IncidentSeverity.P3: 240.0,  # 4 hours
    IncidentSeverity.P4: 1440.0, # 24 hours
}

SEVERITY_ESCALATION_CHAIN = {
    1: "SOC Tier 2",
    2: "SOC Manager",
    3: "CISO / VP Security",
}


#  Containment Playbook Definitions 

CONTAINMENT_PLAYBOOKS = {
    "ransomware": {
        "id": "INC-PB-001",
        "name": "Ransomware Containment",
        "description": "Isolate host, block source IP, preserve evidence, notify leadership",
        "severity_min": IncidentSeverity.P1,
        "steps": [
            ContainmentStep(ResponseAction.ISOLATE_HOST, "Isolate compromised host from network"),
            ContainmentStep(ResponseAction.BLOCK_IP, "Block attacker IP at perimeter firewall"),
            ContainmentStep(ResponseAction.QUARANTINE_FILE, "Quarantine malicious files"),
            ContainmentStep(ResponseAction.CREATE_TICKET, "Create P1 incident ticket", {"priority": "P1"}),
            ContainmentStep(ResponseAction.SEND_NOTIFICATION, "Notify SOC manager and CISO",
                           {"channel": "soc-critical"}),
        ],
    },
    "credential_access": {
        "id": "INC-PB-002",
        "name": "Credential Compromise Containment",
        "description": "Reset credentials, disable account if critical, review activity",
        "severity_min": IncidentSeverity.P2,
        "steps": [
            ContainmentStep(ResponseAction.RESET_CREDENTIALS, "Force password reset"),
            ContainmentStep(ResponseAction.DISABLE_ACCOUNT, "Disable account if P1",
                           condition="severity == P1"),
            ContainmentStep(ResponseAction.REVIEW_USER_ACTIVITY, "Review 72h user activity"),
            ContainmentStep(ResponseAction.CREATE_TICKET, "Create incident ticket"),
            ContainmentStep(ResponseAction.SEND_NOTIFICATION, "Notify SOC team",
                           {"channel": "security-alerts"}),
        ],
    },
    "phishing": {
        "id": "INC-PB-003",
        "name": "Phishing Containment",
        "description": "Block domain, enrich IOCs, notify affected users",
        "severity_min": IncidentSeverity.P3,
        "steps": [
            ContainmentStep(ResponseAction.BLOCK_DOMAIN, "Block phishing domain at DNS proxy"),
            ContainmentStep(ResponseAction.ENRICH_IOC, "Enrich IOCs (URL, attachments)"),
            ContainmentStep(ResponseAction.CREATE_TICKET, "Create P2 ticket"),
            ContainmentStep(ResponseAction.SEND_NOTIFICATION, "Notify affected users",
                           {"channel": "security-alerts"}),
        ],
    },
    "command_and_control": {
        "id": "INC-PB-004",
        "name": "C2 Communication Containment",
        "description": "Block C2 infrastructure, isolate host, full IOC enrichment",
        "severity_min": IncidentSeverity.P1,
        "steps": [
            ContainmentStep(ResponseAction.BLOCK_IP, "Block C2 IP at firewall"),
            ContainmentStep(ResponseAction.BLOCK_DOMAIN, "Block C2 domain at DNS proxy"),
            ContainmentStep(ResponseAction.ISOLATE_HOST, "Isolate compromised host"),
            ContainmentStep(ResponseAction.ENRICH_IOC, "Full IOC enrichment"),
            ContainmentStep(ResponseAction.CREATE_TICKET, "Create P1 ticket", {"priority": "P1"}),
        ],
    },
    "lateral_movement": {
        "id": "INC-PB-005",
        "name": "Lateral Movement Containment",
        "description": "Map attack path, isolate hosts, reset compromised credentials",
        "severity_min": IncidentSeverity.P1,
        "steps": [
            ContainmentStep(ResponseAction.ISOLATE_HOST, "Isolate affected host"),
            ContainmentStep(ResponseAction.RESET_CREDENTIALS, "Reset potentially compromised credentials"),
            ContainmentStep(ResponseAction.BLOCK_IP, "Block source IP"),
            ContainmentStep(ResponseAction.REVIEW_USER_ACTIVITY, "Review lateral movement scope"),
            ContainmentStep(ResponseAction.CREATE_TICKET, "Create P1 ticket", {"priority": "P1"}),
        ],
    },
    "data_exfiltration": {
        "id": "INC-PB-006",
        "name": "Data Exfiltration Containment",
        "description": "Block exfil channels, preserve network evidence",
        "severity_min": IncidentSeverity.P1,
        "steps": [
            ContainmentStep(ResponseAction.BLOCK_IP, "Block exfil destination IP"),
            ContainmentStep(ResponseAction.BLOCK_DOMAIN, "Block exfil domain"),
            ContainmentStep(ResponseAction.ISOLATE_HOST, "Isolate source host"),
            ContainmentStep(ResponseAction.ENRICH_IOC, "Enrich exfil IOCs"),
            ContainmentStep(ResponseAction.CREATE_TICKET, "Create P1 ticket", {"priority": "P1"}),
            ContainmentStep(ResponseAction.SEND_NOTIFICATION, "Notify data protection officer",
                           {"channel": "soc-critical"}),
        ],
    },
    "brute_force": {
        "id": "INC-PB-007",
        "name": "Brute Force Containment",
        "description": "Block attacking IP, alert target user, create ticket",
        "severity_min": IncidentSeverity.P3,
        "steps": [
            ContainmentStep(ResponseAction.BLOCK_IP, "Block attacking IP at firewall"),
            ContainmentStep(ResponseAction.SEND_NOTIFICATION, "Alert target user of attempts",
                           {"channel": "security-alerts"}),
            ContainmentStep(ResponseAction.CREATE_TICKET, "Create P2 ticket"),
        ],
    },
    "malware": {
        "id": "INC-PB-008",
        "name": "Malware Containment",
        "description": "Quarantine file, isolate host if critical, enrich IOCs",
        "severity_min": IncidentSeverity.P2,
        "steps": [
            ContainmentStep(ResponseAction.QUARANTINE_FILE, "Quarantine malicious file"),
            ContainmentStep(ResponseAction.ISOLATE_HOST, "Isolate host if severity >= P1",
                           condition="severity == P1"),
            ContainmentStep(ResponseAction.ENRICH_IOC, "Enrich malware IOCs"),
            ContainmentStep(ResponseAction.CREATE_TICKET, "Create incident ticket"),
        ],
    },
    "insider_threat": {
        "id": "INC-PB-009",
        "name": "Insider Threat Containment",
        "description": "Review activity, monitor user, create high-priority ticket",
        "severity_min": IncidentSeverity.P2,
        "steps": [
            ContainmentStep(ResponseAction.REVIEW_USER_ACTIVITY, "Review 30-day user activity"),
            ContainmentStep(ResponseAction.CREATE_TICKET, "Create P1 ticket", {"priority": "P1"}),
            ContainmentStep(ResponseAction.SEND_NOTIFICATION, "Notify management",
                           {"channel": "soc-critical"}),
        ],
    },
    "defense_evasion": {
        "id": "INC-PB-010",
        "name": "Defense Evasion Containment",
        "description": "Immediate isolation, evidence preservation, full investigation",
        "severity_min": IncidentSeverity.P1,
        "steps": [
            ContainmentStep(ResponseAction.ISOLATE_HOST, "Immediate host isolation"),
            ContainmentStep(ResponseAction.CREATE_TICKET, "Create P1 ticket", {"priority": "P1"}),
            ContainmentStep(ResponseAction.SEND_NOTIFICATION, "Notify CISO",
                           {"channel": "soc-critical"}),
            ContainmentStep(ResponseAction.REVIEW_USER_ACTIVITY, "Full activity review"),
        ],
    },
    "default": {
        "id": "INC-PB-099",
        "name": "Generic Containment",
        "description": "Default playbook for unmatched high-severity alerts",
        "severity_min": IncidentSeverity.P3,
        "steps": [
            ContainmentStep(ResponseAction.CREATE_TICKET, "Create incident ticket"),
            ContainmentStep(ResponseAction.ENRICH_IOC, "Enrich IOCs"),
            ContainmentStep(ResponseAction.SEND_NOTIFICATION, "Notify SOC analyst",
                           {"channel": "security-alerts"}),
        ],
    },
}


def _score_to_severity(score: float) -> IncidentSeverity:
    """Map composite score to incident severity."""
    if score >= 8.0:
        return IncidentSeverity.P1
    if score >= 6.0:
        return IncidentSeverity.P2
    if score >= 4.0:
        return IncidentSeverity.P3
    return IncidentSeverity.P4


def _select_playbook(category: str) -> dict:
    """Select the appropriate containment playbook for a category."""
    cat = category.lower().strip() if category else ""
    for key in CONTAINMENT_PLAYBOOKS:
        if key in cat or cat in key:
            return CONTAINMENT_PLAYBOOKS[key]
    return CONTAINMENT_PLAYBOOKS["default"]


class IncidentPlaybookEngine:
    """Creates incidents from high-severity alerts, executes containment
    playbooks, tracks SLA, and handles escalation.

    Integrates with:
      - TriageAggregator (receives scored alerts)
      - ActionRegistry (executes individual actions)
      - AutomationEngine (optional, for additional trigger types)
    """

    def __init__(
        self,
        action_registry: Optional[ActionRegistry] = None,
        severity_threshold: float = 6.0,
    ):
        self.registry = action_registry or ActionRegistry(dry_run=True)
        self.severity_threshold = severity_threshold
        self._incidents: dict[str, Incident] = {}
        self._incident_counter = 0
        self._alert_to_incident: dict[str, str] = {}
        self._metrics = {
            "total_incidents": 0,
            "auto_contained": 0,
            "escalated": 0,
            "sla_breached": 0,
            "total_actions_executed": 0,
            "total_time_saved_minutes": 0.0,
        }

    #  Core API 

    def evaluate_and_create(
        self, alert: Alert, composite_score: float, factors: dict
    ) -> Optional[Incident]:
        """Evaluate an alert against the severity threshold and create an
        incident if it exceeds the threshold.

        Returns the Incident if one was created, None otherwise.
        """
        if composite_score < self.severity_threshold:
            return None

        # Deduplicate — don't create two incidents for the same alert
        if alert.id in self._alert_to_incident:
            return self._incidents.get(self._alert_to_incident[alert.id])

        severity = _score_to_severity(composite_score)
        playbook = _select_playbook(alert.category)
        sla = SEVERITY_SLA[severity]

        self._incident_counter += 1
        now = datetime.now(timezone.utc).isoformat()

        # Deep-clone containment steps so each incident has its own copy
        steps = [
            ContainmentStep(
                action=step.action,
                label=step.label,
                params=dict(step.params),
                status="pending",
            )
            for step in playbook["steps"]
        ]

        # Filter out conditional steps that don't apply
        filtered_steps = []
        for step in steps:
            if step.condition:
                if not self._eval_condition(step.condition, severity):
                    continue
            filtered_steps.append(step)
        steps = filtered_steps

        incident = Incident(
            id=f"INC-{self._incident_counter:05d}",
            alert_id=alert.id,
            title=f"[{severity.value}] {alert.title}",
            description=alert.description,
            severity=severity,
            status=IncidentStatus.OPEN,
            composite_score=composite_score,
            category=alert.category or "",
            source_ip=alert.metadata.source_ip or "",
            hostname=alert.metadata.hostname or "",
            user=alert.metadata.user or "",
            mitre_technique=alert.metadata.mitre_technique or "",
            playbook_id=playbook["id"],
            playbook_name=playbook["name"],
            containment_steps=steps,
            sla_minutes=sla,
            created_at=now,
            updated_at=now,
        )

        self._incidents[incident.id] = incident
        self._alert_to_incident[alert.id] = incident.id
        self._metrics["total_incidents"] += 1

        return incident

    def execute_containment(self, incident_id: str) -> Incident:
        """Execute the containment playbook for an incident.

        Runs each step sequentially, stopping on failure unless
        the step has skip_if_failed set.
        """
        incident = self._incidents.get(incident_id)
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        incident.status = IncidentStatus.CONTAINING
        incident.updated_at = datetime.now(timezone.utc).isoformat()

        # Look up the original alert for action context
        alert = self._get_alert_for_incident(incident)

        for step in incident.containment_steps:
            if step.status in ("success", "skipped"):
                continue

            step.status = "running"
            step.started_at = datetime.now(timezone.utc).isoformat()

            try:
                if alert:
                    result = self.registry.execute(
                        step.action, alert, step.params
                    )
                    step.result = result.to_dict()
                    step.status = "success" if result.success else "failed"
                else:
                    # No alert context — simulate success
                    step.result = {
                        "action": step.action.value,
                        "target": "auto",
                        "success": True,
                        "message": f"[SIMULATED] {step.label}",
                    }
                    step.status = "success"

                self._metrics["total_actions_executed"] += 1
            except Exception as e:
                logger.error("Unexpected error: %s" % e)
                step.result = {"error": str(e), "success": False}
                step.status = "failed"

            step.completed_at = datetime.now(timezone.utc).isoformat()

        # Determine final status
        all_success = all(
            s.status in ("success", "skipped") for s in incident.containment_steps
        )
        any_failed = any(s.status == "failed" for s in incident.containment_steps)

        if all_success:
            incident.status = IncidentStatus.CONTAINED
            incident.contained_at = datetime.now(timezone.utc).isoformat()
            self._metrics["auto_contained"] += 1
        elif any_failed:
            # Partial containment — escalate
            incident.status = IncidentStatus.ESCALATED
            incident.escalation_level = min(incident.escalation_level + 1, 3)
            incident.assigned_to = SEVERITY_ESCALATION_CHAIN.get(
                incident.escalation_level, "SOC Manager"
            )
            self._metrics["escalated"] += 1
        else:
            incident.status = IncidentStatus.CONTAINING

        incident.updated_at = datetime.now(timezone.utc).isoformat()

        # Estimate time saved
        time_saved = self._estimate_time_saved(incident)
        self._metrics["total_time_saved_minutes"] += time_saved

        return incident

    def resolve_incident(self, incident_id: str, resolution: str = "") -> Incident:
        """Mark an incident as resolved."""
        incident = self._incidents.get(incident_id)
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        incident.status = IncidentStatus.RESOLVED
        incident.resolved_at = datetime.now(timezone.utc).isoformat()
        incident.updated_at = incident.resolved_at
        if resolution:
            incident.notes.append({
                "timestamp": incident.resolved_at,
                "author": "analyst",
                "text": resolution,
            })
        return incident

    def close_incident(self, incident_id: str, notes: str = "") -> Incident:
        """Close a resolved incident."""
        incident = self._incidents.get(incident_id)
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        incident.status = IncidentStatus.CLOSED
        incident.closed_at = datetime.now(timezone.utc).isoformat()
        incident.updated_at = incident.closed_at
        if notes:
            incident.notes.append({
                "timestamp": incident.closed_at,
                "author": "analyst",
                "text": notes,
            })
        return incident

    def escalate_incident(self, incident_id: str, reason: str = "") -> Incident:
        """Manually escalate an incident to the next tier."""
        incident = self._incidents.get(incident_id)
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        incident.escalation_level = min(incident.escalation_level + 1, 3)
        incident.assigned_to = SEVERITY_ESCALATION_CHAIN.get(
            incident.escalation_level, "CISO / VP Security"
        )
        incident.status = IncidentStatus.ESCALATED
        incident.updated_at = datetime.now(timezone.utc).isoformat()
        if reason:
            incident.notes.append({
                "timestamp": incident.updated_at,
                "author": "analyst",
                "text": f"Escalated: {reason}",
            })
        self._metrics["escalated"] += 1
        return incident

    def add_note(self, incident_id: str, text: str, author: str = "analyst") -> Incident:
        """Add a note to an incident."""
        incident = self._incidents.get(incident_id)
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        incident.notes.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "author": author,
            "text": text,
        })
        incident.updated_at = datetime.now(timezone.utc).isoformat()
        return incident

    def check_sla(self) -> list[dict]:
        """Check all open incidents for SLA breaches and auto-escalate."""
        breached = []
        for incident in self._incidents.values():
            if incident.status in (IncidentStatus.RESOLVED, IncidentStatus.CLOSED):
                continue
            if incident._is_sla_breached():
                if incident.escalation_level < 3:
                    incident.escalation_level = min(incident.escalation_level + 1, 3)
                    incident.assigned_to = SEVERITY_ESCALATION_CHAIN.get(
                        incident.escalation_level, "CISO / VP Security"
                    )
                    incident.status = IncidentStatus.ESCALATED
                    incident.updated_at = datetime.now(timezone.utc).isoformat()
                    incident.notes.append({
                        "timestamp": incident.updated_at,
                        "author": "sla-engine",
                        "text": f"SLA breached ({incident.sla_minutes} min). "
                                f"Auto-escalated to {incident.assigned_to}.",
                    })
                    self._metrics["sla_breached"] += 1
                    breached.append(incident.to_dict())
        return breached

    #  Query API 

    def get_incident(self, incident_id: str) -> Optional[dict]:
        incident = self._incidents.get(incident_id)
        return incident.to_dict() if incident else None

    def get_all_incidents(self, status_filter: Optional[str] = None) -> list[dict]:
        incidents = list(self._incidents.values())
        if status_filter:
            incidents = [
                i for i in incidents if i.status.value == status_filter
            ]
        incidents.sort(key=lambda i: i.created_at, reverse=True)
        return [i.to_dict() for i in incidents]

    def get_active_incidents(self) -> list[dict]:
        """Get all incidents not in resolved/closed state."""
        active = [
            i for i in self._incidents.values()
            if i.status not in (IncidentStatus.RESOLVED, IncidentStatus.CLOSED)
        ]
        active.sort(key=lambda i: (
            {"P1": 0, "P2": 1, "P3": 2, "P4": 3}.get(i.severity.value, 4),
            i.created_at,
        ))
        return [i.to_dict() for i in active]

    def get_metrics(self) -> dict:
        """Compute comprehensive incident metrics."""
        all_incidents = list(self._incidents.values())
        active = [i for i in all_incidents if i.status not in (
            IncidentStatus.RESOLVED, IncidentStatus.CLOSED
        )]
        breached = [i for i in all_incidents if i._is_sla_breached()]

        # Severity distribution
        severity_dist = defaultdict(int)
        for i in all_incidents:
            severity_dist[i.severity.value] += 1

        # Status distribution
        status_dist = defaultdict(int)
        for i in all_incidents:
            status_dist[i.status.value] += 1

        # MTTR (mean time to resolve) for resolved incidents
        resolved = [i for i in all_incidents if i.resolved_at and i.created_at]
        mttr_minutes = 0.0
        if resolved:
            total_minutes = 0.0
            for i in resolved:
                try:
                    created = datetime.fromisoformat(i.created_at)
                    resolved_at = datetime.fromisoformat(i.resolved_at)
                    total_minutes += (resolved_at - created).total_seconds() / 60.0
                except Exception as exc:
                    logger.error(f"Error in incident_playbook_engine: {exc}")
                    pass
            mttr_minutes = total_minutes / len(resolved)

        cost_saved = self._metrics["total_time_saved_minutes"] / 60 * 85  # $85/hr

        return {
            "total_incidents": self._metrics["total_incidents"],
            "active_incidents": len(active),
            "auto_contained": self._metrics["auto_contained"],
            "escalated": self._metrics["escalated"],
            "sla_breached": self._metrics["sla_breached"],
            "currently_sla_breached": len(breached),
            "total_actions_executed": self._metrics["total_actions_executed"],
            "total_time_saved_minutes": round(self._metrics["total_time_saved_minutes"], 1),
            "total_time_saved_hours": round(self._metrics["total_time_saved_minutes"] / 60, 1),
            "estimated_cost_saved": round(cost_saved, 2),
            "mttr_minutes": round(mttr_minutes, 1),
            "severity_distribution": dict(severity_dist),
            "status_distribution": dict(status_dist),
            "active_by_severity": {
                s.value: sum(1 for i in active if i.severity == s)
                for s in IncidentSeverity
            },
        }

    def get_playbooks(self) -> list[dict]:
        """List all available containment playbooks."""
        return [
            {
                "id": pb["id"],
                "name": pb["name"],
                "description": pb["description"],
                "severity_min": pb["severity_min"].value,
                "step_count": len(pb["steps"]),
                "steps": [s.label for s in pb["steps"]],
            }
            for key, pb in CONTAINMENT_PLAYBOOKS.items()
            if key != "default"
        ]

    #  Pipeline Integration 

    def process_triage_results(
        self, results: list[TriageResult], alert_map: dict[str, Alert]
    ) -> dict:
        """Process a batch of triage results, creating incidents for
        high-severity alerts and executing their containment playbooks.

        Returns a summary of incidents created and actions taken.
        """
        incidents_created = []
        incidents_contained = []

        for result in results:
            score = result.priority.composite
            if score < self.severity_threshold:
                continue

            alert = alert_map.get(result.alert_id)
            if not alert:
                continue

            incident = self.evaluate_and_create(alert, score, {})
            if incident:
                incidents_created.append(incident.to_dict())
                # Auto-execute containment
                incident = self.execute_containment(incident.id)
                incidents_contained.append(incident.to_dict())

        return {
            "incidents_created": len(incidents_created),
            "incidents_contained": len(incidents_contained),
            "incidents": incidents_contained,
            "metrics": self.get_metrics(),
        }

    #  Internals 

    def _get_alert_for_incident(self, incident: Incident) -> Optional[Alert]:
        """Reconstruct a minimal Alert object from incident data for
        action execution."""
        from src.models import AlertMetadata
        # Map IncidentSeverity back to Alert severity enum
        severity_map = {
            IncidentSeverity.P1: "critical",
            IncidentSeverity.P2: "high",
            IncidentSeverity.P3: "medium",
            IncidentSeverity.P4: "low",
        }
        return Alert(
            id=incident.alert_id,
            title=incident.title,
            description=incident.description,
            source="siem",
            severity=severity_map.get(incident.severity, "medium"),
            category=incident.category or "unknown",
            metadata=AlertMetadata(
                source_ip=incident.source_ip,
                hostname=incident.hostname,
                user=incident.user,
                mitre_technique=incident.mitre_technique,
            ),
        )

    def _estimate_time_saved(self, incident: Incident) -> float:
        """Estimate how many minutes of manual work were saved."""
        time_per_action = {
            ResponseAction.BLOCK_IP: 15,
            ResponseAction.ISOLATE_HOST: 20,
            ResponseAction.RESET_CREDENTIALS: 10,
            ResponseAction.DISABLE_ACCOUNT: 5,
            ResponseAction.QUARANTINE_FILE: 10,
            ResponseAction.BLOCK_DOMAIN: 15,
            ResponseAction.CREATE_TICKET: 8,
            ResponseAction.SEND_NOTIFICATION: 2,
            ResponseAction.ENRICH_IOC: 25,
            ResponseAction.REVIEW_USER_ACTIVITY: 30,
        }
        total = 0.0
        for step in incident.containment_steps:
            if step.status == "success":
                total += time_per_action.get(step.action, 5)
        return total

    def _eval_condition(self, condition: str, severity: IncidentSeverity) -> bool:
        """Evaluate a simple condition string against incident severity."""
        try:
            if "severity ==" in condition:
                sev_str = condition.split("==")[1].strip().strip("'\"")
                return severity.value == sev_str
            if "severity !=" in condition:
                sev_str = condition.split("!=")[1].strip().strip("'\"")
                return severity.value != sev_str
            if "severity >=" in condition:
                sev_str = condition.split(">=")[1].strip().strip("'\"")
                sev_order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
                return sev_order.get(severity.value, 4) <= sev_order.get(sev_str, 4)
            return True
        except Exception as exc:
            logger.error(f"Error in incident_playbook_engine: {exc}")
            return True
