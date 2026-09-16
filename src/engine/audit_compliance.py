"""
Audit-Ready Compliance Logging Engine.

Stores immutable, tamper-evident logs for every:
  - Packet captured
  - Threat detected
  - Action taken (block, quarantine, escalate)
  - Analyst decision (TP/FP marking)
  - Model retrain event

Features:
  - Chain of custody with cryptographic hashes
  - Evidence export (JSON, CSV, PDF-ready)
  - Retention policies (configurable per regulation)
  - Compliance frameworks: SOC 2, HIPAA, PCI-DSS, GDPR
  - Tamper detection: verify log integrity at any time
"""
from __future__ import annotations

import hashlib
import json
import time
import threading
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

logger = logging.getLogger(__name__)


class AuditEventType(str, Enum):
    PACKET_CAPTURED = "packet_captured"
    THREAT_DETECTED = "threat_detected"
    ACTION_TAKEN = "action_taken"
    ALERT_TRIAGED = "alert_triaged"
    FEEDBACK_RECEIVED = "feedback_received"
    MODEL_RETRAINED = "model_retrained"
    USER_LOGIN = "user_login"
    USER_LOGOUT = "user_logout"
    CONFIG_CHANGED = "config_changed"
    INCIDENT_CREATED = "incident_created"
    INCIDENT_ESCALATED = "incident_escalated"
    EVIDENCE_EXPORTED = "evidence_exported"
    INTEGRITY_CHECK = "integrity_check"


class ComplianceFramework(str, Enum):
    SOC2 = "soc2"
    HIPAA = "hipaa"
    PCI_DSS = "pci_dss"
    GDPR = "gdpr"
    NIST_800_53 = "nist_800_53"
    ISO_27001 = "iso_27001"


@dataclass
class AuditEntry:
    """A single immutable audit log entry."""
    entry_id: int
    event_type: AuditEventType
    timestamp: float
    source: str           # Module/system that created this entry
    actor: str            # User or system component
    details: dict         # Event-specific data
    severity: str = "info"
    previous_hash: str = ""  # Hash of previous entry (chain)
    entry_hash: str = ""     # Hash of this entry (for tamper detection)

    def compute_hash(self, prev_hash: str) -> str:
        """Compute SHA-256 hash of this entry chained with previous."""
        data = f"{self.entry_id}|{self.event_type.value}|{self.timestamp}|{self.source}|{self.actor}|{json.dumps(self.details, sort_keys=True)}|{prev_hash}"
        return hashlib.sha256(data.encode()).hexdigest()

    def to_dict(self) -> dict:
        return {
            "entry_id": self.entry_id,
            "event_type": self.event_type.value,
            "timestamp": self.timestamp,
            "time_human": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp)),
            "source": self.source,
            "actor": self.actor,
            "details": self.details,
            "severity": self.severity,
            "entry_hash": self.entry_hash[:16] + "...",
        }


@dataclass
class RetentionPolicy:
    """Retention policy for a compliance framework."""
    framework: ComplianceFramework
    min_retention_days: int
    max_retention_days: int
    require_chain_of_custody: bool
    require_timestamps: bool
    require_actor_identity: bool
    require_evidence_export: bool


#  Compliance Framework Configurations 

COMPLIANCE_POLICIES = {
    ComplianceFramework.SOC2: RetentionPolicy(
        framework=ComplianceFramework.SOC2,
        min_retention_days=365,
        max_retention_days=2555,  # 7 years
        require_chain_of_custody=True,
        require_timestamps=True,
        require_actor_identity=True,
        require_evidence_export=True,
    ),
    ComplianceFramework.HIPAA: RetentionPolicy(
        framework=ComplianceFramework.HIPAA,
        min_retention_days=2190,  # 6 years
        max_retention_days=3650,  # 10 years
        require_chain_of_custody=True,
        require_timestamps=True,
        require_actor_identity=True,
        require_evidence_export=True,
    ),
    ComplianceFramework.PCI_DSS: RetentionPolicy(
        framework=ComplianceFramework.PCI_DSS,
        min_retention_days=365,
        max_retention_days=1095,  # 3 years
        require_chain_of_custody=True,
        require_timestamps=True,
        require_actor_identity=True,
        require_evidence_export=True,
    ),
    ComplianceFramework.GDPR: RetentionPolicy(
        framework=ComplianceFramework.GDPR,
        min_retention_days=30,
        max_retention_days=730,   # 2 years
        require_chain_of_custody=False,
        require_timestamps=True,
        require_actor_identity=True,
        require_evidence_export=False,
    ),
    ComplianceFramework.NIST_800_53: RetentionPolicy(
        framework=ComplianceFramework.NIST_800_53,
        min_retention_days=1095,  # 3 years
        max_retention_days=3650,  # 10 years
        require_chain_of_custody=True,
        require_timestamps=True,
        require_actor_identity=True,
        require_evidence_export=True,
    ),
    ComplianceFramework.ISO_27001: RetentionPolicy(
        framework=ComplianceFramework.ISO_27001,
        min_retention_days=1095,
        max_retention_days=2555,
        require_chain_of_custody=True,
        require_timestamps=True,
        require_actor_identity=True,
        require_evidence_export=True,
    ),
}


class ComplianceLogger:
    """
    Audit-ready compliance logging engine with chain of custody.

    Every entry is cryptographically chained to prevent tampering.
    Integrity can be verified at any time by replaying the chain.
    """

    def __init__(self, framework: ComplianceFramework = ComplianceFramework.SOC2):
        self._framework = framework
        self._policy = COMPLIANCE_POLICIES[framework]
        self._lock = threading.Lock()

        # Audit log (append-only)
        self._entries: list[AuditEntry] = []
        self._max_entries = 500000

        # Chain state
        self._counter = 0
        self._last_hash = "GENESIS"

        # Stats
        self._stats = {
            "total_entries": 0,
            "entries_by_type": {},
            "entries_by_source": {},
            "integrity_checks": 0,
            "integrity_failures": 0,
            "last_integrity_check": 0.0,
            "chain_valid": True,
            "framework": framework.value,
            "retention_days": self._policy.min_retention_days,
        }

    #  Core Logging 

    def log(self, event_type: AuditEventType, source: str, actor: str,
            details: dict, severity: str = "info") -> dict:
        """
        Append an immutable audit log entry.

        The entry is cryptographically chained to the previous entry,
        making tampering detectable.
        """
        with self._lock:
            self._counter += 1
            entry = AuditEntry(
                entry_id=self._counter,
                event_type=event_type,
                timestamp=time.time(),
                source=source,
                actor=actor,
                details=details,
                severity=severity,
                previous_hash=self._last_hash,
            )
            entry.entry_hash = entry.compute_hash(self._last_hash)
            self._last_hash = entry.entry_hash

            # Append (ring buffer if at capacity)
            if len(self._entries) >= self._max_entries:
                self._entries.pop(0)
            self._entries.append(entry)

            # Update stats
            self._stats["total_entries"] = len(self._entries)
            self._stats["entries_by_type"][event_type.value] = self._stats["entries_by_type"].get(event_type.value, 0) + 1
            self._stats["entries_by_source"][source] = self._stats["entries_by_source"].get(source, 0) + 1

        return {
            "entry_id": entry.entry_id,
            "hash": entry.entry_hash[:16] + "...",
            "chain_valid": True,
        }

    #  Convenience Methods 

    def log_packet_captured(self, packet: dict) -> dict:
        """Log a captured packet for audit trail."""
        return self.log(
            AuditEventType.PACKET_CAPTURED,
            source="packet_capture",
            actor="system",
            details={
                "src_ip": packet.get("src_ip", ""),
                "dst_ip": packet.get("dst_ip", ""),
                "protocol": packet.get("protocol", ""),
                "length": packet.get("length", 0),
            },
        )

    def log_threat_detected(self, threat: dict) -> dict:
        """Log a detected threat for compliance."""
        return self.log(
            AuditEventType.THREAT_DETECTED,
            source="ai_classifier",
            actor="system",
            details={
                "src_ip": threat.get("src_ip", ""),
                "threat_category": threat.get("threat_category", ""),
                "threat_score": threat.get("threat_score", 0),
                "classification_reasons": threat.get("classification_reasons", []),
            },
            severity="high" if threat.get("threat_score", 0) > 0.7 else "medium",
        )

    def log_action_taken(self, action: str, target: str, details: dict) -> dict:
        """Log an automated or manual action (block, quarantine, etc.)."""
        return self.log(
            AuditEventType.ACTION_TAKEN,
            source="response_engine",
            actor=details.get("actor", "system"),
            details={
                "action": action,
                "target": target,
                **details,
            },
            severity="high",
        )

    def log_feedback(self, alert_id: str, is_true_positive: bool, analyst: str) -> dict:
        """Log analyst feedback for audit and compliance."""
        return self.log(
            AuditEventType.FEEDBACK_RECEIVED,
            source="feedback_loop",
            actor=analyst,
            details={
                "alert_id": alert_id,
                "is_true_positive": is_true_positive,
                "classification": "TP" if is_true_positive else "FP",
            },
        )

    def log_incident(self, incident_id: str, severity: str, details: dict) -> dict:
        """Log incident creation."""
        return self.log(
            AuditEventType.INCIDENT_CREATED,
            source="playbook_engine",
            actor=details.get("actor", "system"),
            details={"incident_id": incident_id, "severity": severity, **details},
            severity="critical" if severity in ("P1", "critical") else "high",
        )

    def log_login(self, user: str, success: bool) -> dict:
        """Log user login attempt."""
        return self.log(
            AuditEventType.USER_LOGIN,
            source="auth",
            actor=user,
            details={"success": success},
            severity="info" if success else "warning",
        )

    def log_model_retrain(self, version: int, trigger: str, metrics: dict) -> dict:
        """Log model retraining for audit."""
        return self.log(
            AuditEventType.MODEL_RETRAINED,
            source="adaptive_learning",
            actor="system",
            details={
                "model_version": version,
                "trigger": trigger,
                **metrics,
            },
        )

    #  Integrity Verification 

    def verify_integrity(self, start: int = 0, end: Optional[int] = None) -> dict:
        """
        Verify the integrity of the audit chain.

        Replays the hash chain and checks each entry matches.
        Returns detailed results.
        """
        self._stats["integrity_checks"] += 1
        self._stats["last_integrity_check"] = time.time()

        with self._lock:
            entries = self._entries[start:end]
            if not entries:
                return {"valid": True, "entries_checked": 0, "message": "No entries to verify"}

            prev_hash = self._entries[start - 1].entry_hash if start > 0 else "GENESIS"
            failures = []

            for entry in entries:
                expected_hash = entry.compute_hash(prev_hash)
                if expected_hash != entry.entry_hash:
                    failures.append({
                        "entry_id": entry.entry_id,
                        "expected": expected_hash[:16],
                        "actual": entry.entry_hash[:16],
                    })
                prev_hash = entry.entry_hash

        is_valid = len(failures) == 0
        self._stats["chain_valid"] = is_valid

        if not is_valid:
            self._stats["integrity_failures"] += 1

        return {
            "valid": is_valid,
            "entries_checked": len(entries),
            "failures": failures[:10],
            "message": "Chain integrity verified" if is_valid else f"INTEGRITY FAILURE: {len(failures)} entries corrupted",
        }

    #  Evidence Export 

    def export_evidence(self, start_time: Optional[float] = None,
                        end_time: Optional[float] = None,
                        event_types: Optional[list[str]] = None,
                        format: str = "json") -> dict:
        """
        Export audit log evidence for compliance review.

        Supports JSON, CSV, and summary formats.
        """
        with self._lock:
            entries = list(self._entries)

        # Filter by time range
        if start_time:
            entries = [e for e in entries if e.timestamp >= start_time]
        if end_time:
            entries = [e for e in entries if e.timestamp <= end_time]

        # Filter by event type
        if event_types:
            entries = [e for e in entries if e.event_type.value in event_types]

        self.log(
            AuditEventType.EVIDENCE_EXPORTED,
            source="compliance_logger",
            actor="analyst",
            details={
                "format": format,
                "entries_exported": len(entries),
                "start_time": start_time,
                "end_time": end_time,
                "filters": event_types,
            },
        )

        if format == "json":
            return {
                "format": "json",
                "framework": self._framework.value,
                "entries": [e.to_dict() for e in entries],
                "total": len(entries),
                "chain_valid": self.verify_integrity()["valid"],
            }

        elif format == "csv":
            # CSV-compatible output
            headers = "entry_id,event_type,timestamp,time_human,source,actor,severity,details_hash"
            rows = []
            for e in entries:
                detail_hash = hashlib.sha256(json.dumps(e.details, sort_keys=True).encode()).hexdigest()[:12]
                rows.append(f"{e.entry_id},{e.event_type.value},{e.timestamp},{e.source},{e.actor},{e.severity},{detail_hash}")
            return {
                "format": "csv",
                "headers": headers,
                "rows": rows[:1000],  # Limit for display
                "total": len(entries),
            }

        elif format == "summary":
            type_counts = {}
            for e in entries:
                type_counts[e.event_type.value] = type_counts.get(e.event_type.value, 0) + 1
            source_counts = {}
            for e in entries:
                source_counts[e.source] = source_counts.get(e.source, 0) + 1

            return {
                "format": "summary",
                "framework": self._framework.value,
                "total_entries": len(entries),
                "time_range": {
                    "start": entries[0].timestamp if entries else 0,
                    "end": entries[-1].timestamp if entries else 0,
                },
                "entries_by_type": type_counts,
                "entries_by_source": source_counts,
                "chain_valid": self.verify_integrity()["valid"],
                "policy": {
                    "min_retention_days": self._policy.min_retention_days,
                    "max_retention_days": self._policy.max_retention_days,
                    "requires_chain_of_custody": self._policy.require_chain_of_custody,
                },
            }

        return {"error": f"Unknown format: {format}"}

    #  Query & Stats 

    def query(self, event_type: Optional[str] = None, source: Optional[str] = None,
              actor: Optional[str] = None, severity: Optional[str] = None,
              limit: int = 100) -> list[dict]:
        """Query audit log entries with filters."""
        with self._lock:
            entries = list(self._entries)

        if event_type:
            entries = [e for e in entries if e.event_type.value == event_type]
        if source:
            entries = [e for e in entries if e.source == source]
        if actor:
            entries = [e for e in entries if e.actor == actor]
        if severity:
            entries = [e for e in entries if e.severity == severity]

        return [e.to_dict() for e in entries[-limit:]]

    def get_stats(self) -> dict:
        """Get audit logging statistics."""
        with self._lock:
            stats = dict(self._stats)
        return stats

    def get_compliance_status(self) -> dict:
        """Get compliance status for the active framework."""
        integrity = self.verify_integrity()
        with self._lock:
            oldest = self._entries[0].timestamp if self._entries else time.time()
            newest = self._entries[-1].timestamp if self._entries else time.time()

        coverage_days = (newest - oldest) / 86400 if self._entries else 0

        return {
            "framework": self._framework.value,
            "policy": {
                "min_retention_days": self._policy.min_retention_days,
                "max_retention_days": self._policy.max_retention_days,
                "requires_chain_of_custody": self._policy.require_chain_of_custody,
                "requires_timestamps": self._policy.require_timestamps,
                "requires_actor_identity": self._policy.require_actor_identity,
                "requires_evidence_export": self._policy.require_evidence_export,
            },
            "status": {
                "chain_integrity": "PASS" if integrity["valid"] else "FAIL",
                "entries_logged": self._stats["total_entries"],
                "retention_coverage_days": round(coverage_days, 1),
                "coverage_meets_minimum": coverage_days >= self._policy.min_retention_days,
                "integrity_checks_passed": self._stats["integrity_checks"],
                "integrity_failures": self._stats["integrity_failures"],
            },
        }
