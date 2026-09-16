"""Kill Chain Timeline — visual timeline of attack progression.

Maps alerts to the Cyber Kill Chain stages:
  1. Reconnaissance — scanning, enumeration
  2. Weaponization — payload preparation
  3. Delivery — phishing, drive-by
  4. Exploitation — vulnerability exploitation
  5. Installation — malware installation
  6. C2 — command and control
  7. Actions — data exfil, destruction

Provides:
  - Timeline of events mapped to kill chain stages
  - Attack path visualization
  - Time-between-stages analysis
  - MITRE ATT&CK technique mapping
"""
from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional


# Kill chain stages
KILL_CHAIN_STAGES = {
    "reconnaissance": {"order": 1, "name": "Reconnaissance", "color": "#3b82f6",
                       "description": "Scanning, enumeration, OSINT"},
    "weaponization": {"order": 2, "name": "Weaponization", "color": "#8b5cf6",
                      "description": "Payload preparation, exploit development"},
    "delivery": {"order": 3, "name": "Delivery", "color": "#f59e0b",
                 "description": "Phishing, drive-by download, USB"},
    "exploitation": {"order": 4, "name": "Exploitation", "color": "#ef4444",
                     "description": "Vulnerability exploitation"},
    "installation": {"order": 5, "name": "Installation", "color": "#dc2626",
                     "description": "Malware installation, persistence"},
    "c2": {"order": 6, "name": "Command & Control", "color": "#f97316",
           "description": "C2 beacon, remote access"},
    "actions": {"order": 7, "name": "Actions on Objectives", "color": "#7c3aed",
                "description": "Data exfiltration, lateral movement, destruction"},
}

# Category to kill chain mapping
CATEGORY_TO_STAGE = {
    "port_scan": "reconnaissance",
    "recon": "reconnaissance",
    "enumeration": "reconnaissance",
    "phishing": "delivery",
    "drive_by": "delivery",
    "exploit": "exploitation",
    "vulnerability": "exploitation",
    "malware": "installation",
    "trojan": "installation",
    "backdoor": "installation",
    "ransomware": "installation",
    "c2_beacon": "c2",
    "c2": "c2",
    "command_control": "c2",
    "exfiltration": "actions",
    "data_theft": "actions",
    "lateral_movement": "actions",
    "privilege_escalation": "actions",
    "credential_dump": "actions",
    "suspicious_conn": "c2",
    "brute_force": "reconnaissance",
}

# MITRE ATT&CK technique mapping
MITRE_TECHNIQUES = {
    "port_scan": {"id": "T1046", "name": "Network Service Scanning"},
    "phishing": {"id": "T1566", "name": "Phishing"},
    "malware": {"id": "T1059", "name": "Command and Scripting Interpreter"},
    "c2_beacon": {"id": "T1071", "name": "Application Layer Protocol"},
    "exfiltration": {"id": "T1041", "name": "Exfiltration Over C2 Channel"},
    "lateral_movement": {"id": "T1021", "name": "Remote Services"},
    "brute_force": {"id": "T1110", "name": "Brute Force"},
    "ransomware": {"id": "T1486", "name": "Data Encrypted for Impact"},
    "credential_dump": {"id": "T1003", "name": "OS Credential Dumping"},
    "privilege_escalation": {"id": "T1068", "name": "Exploitation for Privilege Escalation"},
    "backdoor": {"id": "T1195", "name": "Supply Chain Compromise"},
    "suspicious_conn": {"id": "T1573", "name": "Encrypted Channel"},
}


@dataclass
class TimelineEvent:
    """A single event in the attack timeline."""
    event_id: str
    timestamp: float
    time_human: str
    alert_id: str
    title: str
    category: str
    kill_chain_stage: str
    source_ip: str
    destination_ip: str
    severity: str
    threat_score: float
    confidence: float
    mitre_technique: Optional[dict] = None
    tags: list = field(default_factory=list)
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        stage_info = KILL_CHAIN_STAGES.get(self.kill_chain_stage, {})
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "time_human": self.time_human,
            "alert_id": self.alert_id,
            "title": self.title,
            "category": self.category,
            "kill_chain_stage": self.kill_chain_stage,
            "kill_chain_order": stage_info.get("order", 0),
            "kill_chain_color": stage_info.get("color", "#666"),
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "severity": self.severity,
            "threat_score": self.threat_score,
            "confidence": self.confidence,
            "mitre_technique": self.mitre_technique,
            "tags": self.tags,
            "details": self.details,
        }


@dataclass
class AttackPath:
    """A suspected attack path through the kill chain."""
    path_id: str
    source_ip: str
    events: list[TimelineEvent]
    stages_visited: list[str]
    total_duration_seconds: float
    first_event: float
    last_event: float
    severity: str
    confidence: float

    def to_dict(self) -> dict:
        return {
            "path_id": self.path_id,
            "source_ip": self.source_ip,
            "event_count": len(self.events),
            "stages_visited": self.stages_visited,
            "total_duration_seconds": round(self.total_duration_seconds, 1),
            "total_duration_human": self._format_duration(self.total_duration_seconds),
            "first_event": self.first_event,
            "last_event": self.last_event,
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "kill_chain_coverage": f"{len(self.stages_visited)}/7",
            "events": [e.to_dict() for e in self.events[:20]],
        }

    def _format_duration(self, seconds: float) -> str:
        if seconds < 60:
            return f"{seconds:.0f}s"
        elif seconds < 3600:
            return f"{seconds/60:.1f}m"
        elif seconds < 86400:
            return f"{seconds/3600:.1f}h"
        else:
            return f"{seconds/86400:.1f}d"


class KillChainTimeline:
    """Build and analyze attack timelines from alert data."""

    def __init__(self):
        self._events: list[TimelineEvent] = []
        self._event_counter = 0
        self._attack_paths: list[AttackPath] = []

    def add_alert(self, alert: dict) -> Optional[TimelineEvent]:
        """Add an alert to the timeline."""
        category = alert.get("category", "unknown")
        stage = CATEGORY_TO_STAGE.get(category, "reconnaissance")
        mitre = MITRE_TECHNIQUES.get(category)

        self._event_counter += 1
        ts = alert.get("timestamp", time.time())
        import datetime
        dt = datetime.datetime.fromtimestamp(ts) if ts > 1e9 else datetime.datetime.now()

        event = TimelineEvent(
            event_id=f"EVT-{self._event_counter:06d}",
            timestamp=ts,
            time_human=dt.strftime("%H:%M:%S.%f")[:-3],
            alert_id=alert.get("alert_id", ""),
            title=alert.get("title", alert.get("description", "Unknown event")),
            category=category,
            kill_chain_stage=stage,
            source_ip=alert.get("source_ip", alert.get("src_ip", "")),
            destination_ip=alert.get("destination_ip", alert.get("dst_ip", "")),
            severity=alert.get("severity", "medium"),
            threat_score=alert.get("threat_score", 0.5),
            confidence=alert.get("confidence", 0.5),
            mitre_technique=mitre,
            tags=[],
            details={k: v for k, v in alert.items() if k not in (
                "alert_id", "title", "category", "source_ip", "severity",
                "threat_score", "confidence", "timestamp",
            )},
        )

        self._events.append(event)
        return event

    def build_attack_paths(self) -> list[AttackPath]:
        """Analyze events and build attack paths grouped by source IP."""
        # Group events by source IP
        by_ip = defaultdict(list)
        for event in self._events:
            if event.source_ip:
                by_ip[event.source_ip].append(event)

        paths = []
        path_counter = 0

        for ip, events in by_ip.items():
            if len(events) < 2:
                continue

            # Sort by timestamp
            events.sort(key=lambda e: e.timestamp)

            # Identify kill chain stages visited
            stages = []
            for event in events:
                if event.kill_chain_stage not in stages:
                    stages.append(event.kill_chain_stage)

            # Sort stages by kill chain order
            stages.sort(key=lambda s: KILL_CHAIN_STAGES.get(s, {}).get("order", 0))

            # Calculate duration
            duration = events[-1].timestamp - events[0].timestamp

            # Calculate severity (highest in the path)
            severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
            max_severity = max(events, key=lambda e: severity_order.get(e.severity, 0)).severity

            # Calculate path confidence
            avg_threat = sum(e.threat_score for e in events) / len(events)
            coverage = len(stages) / 7  # 7 kill chain stages
            confidence = (avg_threat * 0.4 + coverage * 0.3 + min(len(events) / 10, 0.3))

            path_counter += 1
            path = AttackPath(
                path_id=f"PATH-{path_counter:04d}",
                source_ip=ip,
                events=events,
                stages_visited=stages,
                total_duration_seconds=duration,
                first_event=events[0].timestamp,
                last_event=events[-1].timestamp,
                severity=max_severity,
                confidence=confidence,
            )
            paths.append(path)

        # Sort by severity then confidence
        severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        paths.sort(key=lambda p: (-severity_order.get(p.severity, 0), -p.confidence))

        self._attack_paths = paths
        return paths

    def get_timeline(self, limit: int = 100) -> list[dict]:
        """Get the full event timeline."""
        return [e.to_dict() for e in self._events[-limit:]]

    def get_attack_paths(self, limit: int = 20) -> list[dict]:
        """Get attack paths."""
        if not self._attack_paths:
            self.build_attack_paths()
        return [p.to_dict() for p in self._attack_paths[:limit]]

    def get_stage_summary(self) -> dict:
        """Get summary of events by kill chain stage."""
        stage_counts = defaultdict(int)
        stage_scores = defaultdict(list)

        for event in self._events:
            stage_counts[event.kill_chain_stage] += 1
            stage_scores[event.kill_chain_stage].append(event.threat_score)

        summary = {}
        for stage_id, info in KILL_CHAIN_STAGES.items():
            count = stage_counts.get(stage_id, 0)
            scores = stage_scores.get(stage_id, [])
            summary[stage_id] = {
                "order": info["order"],
                "name": info["name"],
                "color": info["color"],
                "description": info["description"],
                "event_count": count,
                "avg_threat_score": round(sum(scores) / max(len(scores), 1), 3),
            }

        return summary

    def get_mitre_matrix(self) -> list[dict]:
        """Get MITRE ATT&CK techniques observed."""
        techniques = defaultdict(lambda: {"count": 0, "events": []})

        for event in self._events:
            if event.mitre_technique:
                tid = event.mitre_technique["id"]
                techniques[tid]["id"] = tid
                techniques[tid]["name"] = event.mitre_technique["name"]
                techniques[tid]["count"] += 1
                techniques[tid]["events"].append(event.event_id)

        return sorted(techniques.values(), key=lambda t: -t["count"])

    def get_stats(self) -> dict:
        """Get timeline statistics."""
        stages = defaultdict(int)
        for event in self._events:
            stages[event.kill_chain_stage] += 1

        return {
            "total_events": len(self._events),
            "attack_paths": len(self._attack_paths),
            "stages_with_activity": len(stages),
            "kill_chain_coverage": f"{len(stages)}/7",
            "events_by_stage": dict(stages),
            "mitre_techniques": len(self.get_mitre_matrix()),
        }

    def clear(self):
        """Clear all events and paths."""
        self._events.clear()
        self._attack_paths.clear()
        self._event_counter = 0


# Singleton
kill_chain_timeline = KillChainTimeline()
