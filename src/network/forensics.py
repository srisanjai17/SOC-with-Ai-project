"""
Forensics Analysis Module
Handles packet capture analysis, memory forensics, and evidence collection
"""
from __future__ import annotations

import time
import json
import logging
import hashlib
import threading
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict

logger = logging.getLogger(__name__)


class EvidenceType(Enum):
    """Types of forensic evidence."""
    PACKET_CAPTURE = "packet_capture"
    MEMORY_DUMP = "memory_dump"
    DISK_IMAGE = "disk_image"
    LOG_FILE = "log_file"
    NETWORK_TRAFFIC = "network_traffic"
    FILE_ARTIFACT = "file_artifact"
    REGISTRY_HIVE = "registry_hive"


class AnalysisStatus(Enum):
    """Forensic analysis status."""
    PENDING = "pending"
    ANALYZING = "analyzing"
    COMPLETE = "complete"
    FAILED = "failed"


@dataclass
class ForensicEvidence:
    """Forensic evidence item."""
    evidence_id: str
    evidence_type: EvidenceType
    source: str
    description: str
    collected_at: float = field(default_factory=time.time)
    hash_value: str = ""
    file_path: str = ""
    size_bytes: int = 0
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "evidence_type": self.evidence_type.value,
            "source": self.source,
            "description": self.description,
            "collected_at": self.collected_at,
            "hash_value": self.hash_value,
            "file_path": self.file_path,
            "size_bytes": self.size_bytes,
            "tags": self.tags,
            "metadata": self.metadata,
        }


@dataclass
class ForensicAnalysis:
    """Forensic analysis result."""
    analysis_id: str
    evidence_id: str
    status: AnalysisStatus = AnalysisStatus.PENDING
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    findings: List[Dict[str, Any]] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    analyst: str = "automated"
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "analysis_id": self.analysis_id,
            "evidence_id": self.evidence_id,
            "status": self.status.value,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "findings": self.findings,
            "recommendations": self.recommendations,
            "risk_score": self.risk_score,
            "analyst": self.analyst,
        }


class ForensicsEngine:
    """Forensics analysis engine."""
    
    def __init__(self):
        self._lock = threading.RLock()
        self._evidence: Dict[str, ForensicEvidence] = {}
        self._analyses: Dict[str, ForensicAnalysis] = {}
        self._evidence_counter = 0
        self._analysis_counter = 0
        self._stats = {
            "total_evidence": 0,
            "total_analyses": 0,
            "analyses_complete": 0,
            "analyses_pending": 0,
        }
    
    def collect_evidence(self, evidence_type: EvidenceType, source: str,
                        description: str, tags: List[str] = None) -> ForensicEvidence:
        """Collect forensic evidence."""
        with self._lock:
            self._evidence_counter += 1
            evidence_id = f"EVD-{int(time.time())}-{self._evidence_counter:04d}"
            
            evidence = ForensicEvidence(
                evidence_id=evidence_id,
                evidence_type=evidence_type,
                source=source,
                description=description,
                tags=tags or [],
            )
            
            self._evidence[evidence_id] = evidence
            self._stats["total_evidence"] = len(self._evidence)
            
            logger.info(f"Evidence collected: {evidence_id} ({evidence_type.value})")
            return evidence
    
    def start_analysis(self, evidence_id: str, analyst: str = "automated") -> Optional[ForensicAnalysis]:
        """Start forensic analysis on evidence."""
        with self._lock:
            evidence = self._evidence.get(evidence_id)
            if not evidence:
                return None
            
            self._analysis_counter += 1
            analysis_id = f"ANA-{int(time.time())}-{self._analysis_counter:04d}"
            
            analysis = ForensicAnalysis(
                analysis_id=analysis_id,
                evidence_id=evidence_id,
                started_at=time.time(),
                analyst=analyst,
            )
            
            self._analyses[analysis_id] = analysis
            self._stats["total_analyses"] = len(self._analyses)
            self._stats["analyses_pending"] = len([a for a in self._analyses.values() 
                                                   if a.status == AnalysisStatus.PENDING])
            
            logger.info(f"Analysis started: {analysis_id} for evidence {evidence_id}")
            return analysis
    
    def complete_analysis(self, analysis_id: str, findings: List[Dict[str, Any]],
                         recommendations: List[str] = None, risk_score: float = 0) -> bool:
        """Complete forensic analysis with findings."""
        with self._lock:
            analysis = self._analyses.get(analysis_id)
            if not analysis:
                return False
            
            analysis.status = AnalysisStatus.COMPLETE
            analysis.completed_at = time.time()
            analysis.findings = findings
            analysis.recommendations = recommendations or []
            analysis.risk_score = risk_score
            
            self._stats["analyses_complete"] = len([a for a in self._analyses.values() 
                                                    if a.status == AnalysisStatus.COMPLETE])
            self._stats["analyses_pending"] = len([a for a in self._analyses.values() 
                                                   if a.status == AnalysisStatus.PENDING])
            
            logger.info(f"Analysis completed: {analysis_id} with {len(findings)} findings")
            return True
    
    def get_evidence(self, evidence_id: str) -> Optional[ForensicEvidence]:
        """Get evidence by ID."""
        return self._evidence.get(evidence_id)
    
    def get_all_evidence(self, evidence_type: Optional[EvidenceType] = None) -> List[ForensicEvidence]:
        """Get all evidence with optional filtering."""
        with self._lock:
            evidence = list(self._evidence.values())
            if evidence_type:
                evidence = [e for e in evidence if e.evidence_type == evidence_type]
            return evidence
    
    def get_analysis(self, analysis_id: str) -> Optional[ForensicAnalysis]:
        """Get analysis by ID."""
        return self._analyses.get(analysis_id)
    
    def get_all_analyses(self, status: Optional[AnalysisStatus] = None) -> List[ForensicAnalysis]:
        """Get all analyses with optional filtering."""
        with self._lock:
            analyses = list(self._analyses.values())
            if status:
                analyses = [a for a in analyses if a.status == status]
            return analyses
    
    def get_stats(self) -> Dict[str, Any]:
        """Get engine statistics."""
        with self._lock:
            return self._stats.copy()

    def record_response(self, trace_id: str, action: str, target: str, result: str) -> None:
        """Record an automated response action in forensics."""
        try:
            self.collect_evidence(
                EvidenceType.NETWORK_TRAFFIC,
                source="automated_response",
                data={
                    "trace_id": trace_id,
                    "action": action,
                    "target": target,
                    "result": result,
                    "timestamp": time.time(),
                },
                tags=[action, "response"],
            )
        except Exception:
            pass

    def record_packet(self, event_dict: dict) -> None:
        """Record a packet/event for forensic analysis."""
        try:
            self.collect_evidence(
                EvidenceType.NETWORK_TRAFFIC,
                source=event_dict.get("source", "network"),
                data=event_dict,
                tags=[event_dict.get("classification", "unknown")],
            )
        except Exception:
            pass

    def get_traces(self, limit: int = 10, suspicious_only: bool = False) -> List[Dict[str, Any]]:
        """Get recent traces (backward compatibility)."""
        evidence = self.get_all_evidence(EvidenceType.NETWORK_TRAFFIC)
        traces = []
        for e in evidence[-limit:]:
            traces.append({
                "trace_id": e.evidence_id,
                **(e.data if isinstance(e.data, dict) else {}),
            })
        return traces


# Singleton
forensics_engine = ForensicsEngine()

# Backward compatibility aliases
NetworkForensics = ForensicsEngine
network_forensics = forensics_engine
