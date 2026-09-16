"""
Automated Incident Response Engine
Handles automated response to security incidents with SLA tracking
"""
from __future__ import annotations

import time
import json
import logging
import threading
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field, asdict
from enum import Enum
from collections import defaultdict

logger = logging.getLogger(__name__)


class IncidentSeverity(Enum):
    """Incident severity levels."""
    P1_CRITICAL = "P1_critical"
    P2_HIGH = "P2_high"
    P3_MEDIUM = "P3_medium"
    P4_LOW = "P4_low"


class IncidentStatus(Enum):
    """Incident status."""
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    ERADICATED = "eradicated"
    RECOVERED = "recovered"
    CLOSED = "closed"


class ActionType(Enum):
    """Response action types."""
    BLOCK_IP = "block_ip"
    ISOLATE_HOST = "isolate_host"
    QUARANTINE = "quarantine"
    CAPTURE_FORENSICS = "capture_forensics"
    ALERT_ANALYST = "alert_analyst"
    RESET_CREDENTIALS = "reset_credentials"
    NOTIFY_MANAGEMENT = "notify_management"
    UPDATE_FIREWALL = "update_firewall"
    SCAN_ENDPOINT = "scan_endpoint"
    DISABLE_ACCOUNT = "disable_account"


@dataclass
class ResponseAction:
    """A single response action."""
    action_type: ActionType
    target: str  # IP, hostname, etc.
    status: str = "pending"  # pending, executing, completed, failed
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    result: str = ""
    executed_by: str = "automated"
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_type": self.action_type.value,
            "target": self.target,
            "status": self.status,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "result": self.result,
            "executed_by": self.executed_by,
        }


@dataclass
class Incident:
    """Security incident."""
    incident_id: str
    title: str
    severity: IncidentSeverity
    status: IncidentStatus = IncidentStatus.OPEN
    source_ip: str = ""
    destination_ip: str = ""
    description: str = ""
    mitre_tactic: str = ""
    mitre_technique: str = ""
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    sla_deadline: float = 0
    actions: List[ResponseAction] = field(default_factory=list)
    timeline: List[Dict[str, Any]] = field(default_factory=list)
    assigned_to: str = ""
    tags: List[str] = field(default_factory=list)
    
    def __post_init__(self):
        if self.sla_deadline == 0:
            sla_minutes = {
                IncidentSeverity.P1_CRITICAL: 15,
                IncidentSeverity.P2_HIGH: 60,
                IncidentSeverity.P3_MEDIUM: 240,
                IncidentSeverity.P4_LOW: 1440,
            }
            self.sla_deadline = self.created_at + (sla_minutes.get(self.severity, 60) * 60)
    
    @property
    def sla_remaining(self) -> float:
        """SLA time remaining in seconds."""
        return max(0, self.sla_deadline - time.time())
    
    @property
    def sla_breached(self) -> bool:
        """Check if SLA has been breached."""
        return time.time() > self.sla_deadline
    
    @property
    def sla_percentage(self) -> float:
        """SLA time used as percentage."""
        total = self.sla_deadline - self.created_at
        if total <= 0:
            return 100
        elapsed = time.time() - self.created_at
        return min(100, (elapsed / total) * 100)
    
    def add_timeline_entry(self, event: str, details: str = ""):
        """Add entry to incident timeline."""
        self.timeline.append({
            "timestamp": time.time(),
            "event": event,
            "details": details,
        })
        self.updated_at = time.time()
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "severity": self.severity.value,
            "status": self.status.value,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "description": self.description,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "sla_deadline": self.sla_deadline,
            "sla_remaining": self.sla_remaining,
            "sla_breached": self.sla_breached,
            "sla_percentage": self.sla_percentage,
            "actions": [a.to_dict() for a in self.actions],
            "timeline": self.timeline,
            "assigned_to": self.assigned_to,
            "tags": self.tags,
        }


class IncidentResponseEngine:
    """Automated incident response engine with SLA tracking."""
    
    def __init__(self):
        self._lock = threading.RLock()
        self._incidents: Dict[str, Incident] = {}
        self._incident_counter = 0
        self._stats = {
            "total_incidents": 0,
            "open_incidents": 0,
            "sla_breached": 0,
            "avg_response_time": 0,
            "auto_contained": 0,
        }
        
        # SLA escalation thresholds
        self._escalation_thresholds = {
            0.5: "alert_analyst",   # 50% SLA used
            0.75: "notify_tl",      # 75% SLA used
            0.9: "notify_manager",  # 90% SLA used
            1.0: "escalate_ciso",   # SLA breached
        }
    
    def create_incident(self, title: str, severity: IncidentSeverity,
                       source_ip: str = "", destination_ip: str = "",
                       description: str = "", mitre_tactic: str = "",
                       mitre_technique: str = "") -> Incident:
        """Create a new incident."""
        with self._lock:
            self._incident_counter += 1
            incident_id = f"INC-{int(time.time())}-{self._incident_counter:04d}"
            
            incident = Incident(
                incident_id=incident_id,
                title=title,
                severity=severity,
                source_ip=source_ip,
                destination_ip=destination_ip,
                description=description,
                mitre_tactic=mitre_tactic,
                mitre_technique=mitre_technique,
            )
            
            incident.add_timeline_entry("INCIDENT_CREATED", f"Incident created: {title}")
            self._incidents[incident_id] = incident
            self._update_stats()
            
            # Auto-execute response playbook
            self._auto_respond(incident)
            
            return incident
    
    def _auto_respond(self, incident: Incident):
        """Automatically respond to incident based on severity."""
        responses = {
            IncidentSeverity.P1_CRITICAL: [
                ResponseAction(ActionType.BLOCK_IP, incident.source_ip),
                ResponseAction(ActionType.ISOLATE_HOST, incident.source_ip),
                ResponseAction(ActionType.CAPTURE_FORENSICS, incident.source_ip),
                ResponseAction(ActionType.ALERT_ANALYST, incident.source_ip),
                ResponseAction(ActionType.NOTIFY_MANAGEMENT, incident.source_ip),
            ],
            IncidentSeverity.P2_HIGH: [
                ResponseAction(ActionType.BLOCK_IP, incident.source_ip),
                ResponseAction(ActionType.CAPTURE_FORENSICS, incident.source_ip),
                ResponseAction(ActionType.ALERT_ANALYST, incident.source_ip),
            ],
            IncidentSeverity.P3_MEDIUM: [
                ResponseAction(ActionType.ALERT_ANALYST, incident.source_ip),
                ResponseAction(ActionType.SCAN_ENDPOINT, incident.source_ip),
            ],
            IncidentSeverity.P4_LOW: [
                ResponseAction(ActionType.ALERT_ANALYST, incident.source_ip),
            ],
        }
        
        actions = responses.get(incident.severity, [])
        for action in actions:
            incident.actions.append(action)
            incident.add_timeline_entry("ACTION_QUEUED", f"Queued action: {action.action_type.value}")
        
        self._stats["auto_contained"] += len([a for a in actions 
                                               if a.action_type in (ActionType.BLOCK_IP, ActionType.ISOLATE_HOST)])
    
    def get_incident(self, incident_id: str) -> Optional[Incident]:
        """Get incident by ID."""
        return self._incidents.get(incident_id)
    
    def get_all_incidents(self, severity: Optional[IncidentSeverity] = None,
                         status: Optional[IncidentStatus] = None) -> List[Incident]:
        """Get all incidents with optional filtering."""
        with self._lock:
            incidents = list(self._incidents.values())
            if severity:
                incidents = [i for i in incidents if i.severity == severity]
            if status:
                incidents = [i for i in incidents if i.status == status]
            return sorted(incidents, key=lambda x: x.created_at, reverse=True)
    
    def update_status(self, incident_id: str, status: IncidentStatus) -> bool:
        """Update incident status."""
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident:
                old_status = incident.status
                incident.status = status
                incident.add_timeline_entry("STATUS_CHANGED", 
                                           f"Status changed from {old_status.value} to {status.value}")
                self._update_stats()
                return True
            return False
    
    def get_sla_status(self) -> Dict[str, Any]:
        """Get SLA status for all incidents."""
        with self._lock:
            breached = []
            at_risk = []
            on_track = []
            
            for incident in self._incidents.values():
                if incident.status in (IncidentStatus.CLOSED, IncidentStatus.RECOVERED):
                    continue
                
                if incident.sla_breached:
                    breached.append(incident.to_dict())
                elif incident.sla_percentage > 75:
                    at_risk.append(incident.to_dict())
                else:
                    on_track.append(incident.to_dict())
            
            return {
                "total_active": len(breached) + len(at_risk) + len(on_track),
                "breached": len(breached),
                "at_risk": len(at_risk),
                "on_track": len(on_track),
                "breached_incidents": breached[:5],
                "at_risk_incidents": at_risk[:5],
            }
    
    def _update_stats(self):
        """Update engine statistics."""
        open_count = len([i for i in self._incidents.values() 
                         if i.status not in (IncidentStatus.CLOSED, IncidentStatus.RECOVERED)])
        breached_count = len([i for i in self._incidents.values() if i.sla_breached])
        
        self._stats["total_incidents"] = len(self._incidents)
        self._stats["open_incidents"] = open_count
        self._stats["sla_breached"] = breached_count
    
    def get_stats(self) -> Dict[str, Any]:
        """Get engine statistics."""
        with self._lock:
            self._update_stats()
            return self._stats.copy()


# Singleton
incident_response_engine = IncidentResponseEngine()
