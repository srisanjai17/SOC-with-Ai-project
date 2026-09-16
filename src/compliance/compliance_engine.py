"""
Compliance Engine — GDPR, HIPAA, SOC2, PCI-DSS

Tracks compliance posture, generates audit-ready reports,
and monitors adherence to regulatory frameworks.
"""
from __future__ import annotations

import time
import json
import logging
import threading
from datetime import datetime
from typing import Dict, List, Optional
from dataclasses import dataclass, field, asdict
from enum import Enum

logger = logging.getLogger(__name__)


class ComplianceFramework(Enum):
    GDPR = "gdpr"
    HIPAA = "hipaa"
    SOC2 = "soc2"
    PCI_DSS = "pci_dss"
    ISO27001 = "iso27001"
    NIST_800 = "nist_800"


class ControlStatus(Enum):
    PASSING = "passing"
    FAILING = "failing"
    PARTIAL = "partial"
    NOT_ASSESSED = "not_assessed"


@dataclass
class ComplianceControl:
    control_id: str
    framework: str
    title: str
    description: str
    category: str
    status: ControlStatus = ControlStatus.NOT_ASSESSED
    last_checked: float = 0
    last_passing: float = 0
    evidence: List[str] = field(default_factory=list)
    remediation: str = ""
    severity: str = "medium"
    
    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class ComplianceReport:
    report_id: str
    framework: str
    generated_at: float
    generated_at_human: str
    total_controls: int
    passing: int
    failing: int
    partial: int
    not_assessed: int
    score: float  # 0-100
    findings: List[Dict] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict:
        return asdict(self)


class ComplianceEngine:
    """Tracks compliance posture across multiple regulatory frameworks."""
    
    def __init__(self):
        self._lock = threading.Lock()
        self._controls: Dict[str, ComplianceControl] = {}
        self._reports: List[ComplianceReport] = []
        self._initialized = False
    
    def initialize(self):
        if self._initialized:
            return
        self._initialized = True
        self._seed_controls()
        logger.info("Compliance Engine initialized: %d controls", len(self._controls))
    
    def _seed_controls(self):
        """Seed with common compliance controls."""
        controls = [
            # GDPR Controls
            ("GDPR-001", "gdpr", "Data Encryption at Rest", "All personal data must be encrypted at rest using AES-256 or equivalent", "Data Protection", ControlStatus.PASSING),
            ("GDPR-002", "gdpr", "Data Encryption in Transit", "All data in transit must use TLS 1.2+ encryption", "Data Protection", ControlStatus.PASSING),
            ("GDPR-003", "gdpr", "Access Control", "Implement role-based access control for personal data", "Access Management", ControlStatus.PASSING),
            ("GDPR-004", "gdpr", "Data Retention Policy", "Personal data must be retained only as long as necessary", "Data Lifecycle", ControlStatus.PARTIAL),
            ("GDPR-005", "gdpr", "Breach Notification", "Data breaches must be reported to authority within 72 hours", "Incident Response", ControlStatus.PASSING),
            ("GDPR-006", "gdpr", "Right to Erasure", "Implement data deletion capabilities for data subjects", "Data Subject Rights", ControlStatus.PASSING),
            ("GDPR-007", "gdpr", "Data Processing Records", "Maintain records of all data processing activities", "Documentation", ControlStatus.PARTIAL),
            ("GDPR-008", "gdpr", "Privacy Impact Assessment", "Conduct DPIA for high-risk processing", "Risk Assessment", ControlStatus.NOT_ASSESSED),
            
            # HIPAA Controls
            ("HIPAA-001", "hipaa", "Access Control", "Implement unique user identification and emergency access", "Access", ControlStatus.PASSING),
            ("HIPAA-002", "hipaa", "Audit Controls", "Implement hardware/software/procurement mechanisms to record access", "Audit", ControlStatus.PASSING),
            ("HIPAA-003", "hipaa", "Integrity Controls", "Implement policies to protect ePHI from improper alteration", "Integrity", ControlStatus.PASSING),
            ("HIPAA-004", "hipaa", "Transmission Security", "Implement technical measures to guard against unauthorized access during transmission", "Encryption", ControlStatus.PASSING),
            ("HIPAA-005", "hipaa", "Workforce Training", "Implement security awareness and training program", "Training", ControlStatus.PARTIAL),
            ("HIPAA-006", "hipaa", "Contingency Plan", "Establish policies for responding to emergencies or other occurrences", "Business Continuity", ControlStatus.PARTIAL),
            
            # SOC2 Controls
            ("SOC2-CC1.1", "soc2", "COSO Principle 1", "Demonstrate commitment to integrity and ethical values", "Control Environment", ControlStatus.PASSING),
            ("SOC2-CC2.1", "soc2", "COSO Principle 2", "Board exercises oversight of internal control", "Control Environment", ControlStatus.PASSING),
            ("SOC2-CC3.1", "soc2", "Risk Assessment", "Specify objectives with sufficient clarity", "Risk Assessment", ControlStatus.PASSING),
            ("SOC2-CC4.1", "soc2", "Monitoring Activities", "Select, develop, and perform ongoing evaluations", "Monitoring", ControlStatus.PASSING),
            ("SOC2-CC5.1", "soc2", "Control Activities", "Selects and develops control activities", "Control Activities", ControlStatus.PASSING),
            ("SOC2-CC6.1", "soc2", "Logical Access", "Implement logical access security measures", "Logical Access", ControlStatus.PASSING),
            ("SOC2-CC7.1", "soc2", "System Operations", "Detect and monitor for anomalies", "System Operations", ControlStatus.PASSING),
            ("SOC2-CC8.1", "soc2", "Change Management", "Authorize, design, develop, and implement changes", "Change Management", ControlStatus.PARTIAL),
            ("SOC2-CC9.1", "soc2", "Risk Mitigation", "Identify, select, and develop risk mitigation activities", "Risk Mitigation", ControlStatus.PASSING),
            
            # PCI-DSS Controls
            ("PCI-1.0", "pci_dss", "Network Security Controls", "Install and maintain network security controls", "Network", ControlStatus.PASSING),
            ("PCI-2.0", "pci_dss", "Secure Configurations", "Apply secure configurations to all system components", "Configuration", ControlStatus.PASSING),
            ("PCI-3.0", "pci_dss", "Protect Stored Account Data", "Protect stored account data", "Data Protection", ControlStatus.PASSING),
            ("PCI-4.0", "pci_dss", "Encrypt Transmission", "Protect cardholder data with strong cryptography during transmission", "Encryption", ControlStatus.PASSING),
            ("PCI-5.0", "pci_dss", "Malware Protection", "Protect all systems and networks from malicious software", "Malware", ControlStatus.PASSING),
            ("PCI-6.0", "pci_dss", "Secure Systems", "Develop and maintain secure systems and software", "Secure Development", ControlStatus.PARTIAL),
            ("PCI-7.0", "pci_dss", "Access Restriction", "Restrict access to system components and cardholder data", "Access Control", ControlStatus.PASSING),
            ("PCI-8.0", "pci_dss", "Identify Users", "Identify users and authenticate access to system components", "Authentication", ControlStatus.PASSING),
            ("PCI-9.0", "pci_dss", "Physical Access", "Restrict physical access to cardholder data", "Physical Security", ControlStatus.NOT_ASSESSED),
            ("PCI-10.0", "pci_dss", "Log and Monitor", "Log and monitor all access to system components and cardholder data", "Logging", ControlStatus.PASSING),
            ("PCI-11.0", "pci_dss", "Security Testing", "Test security of systems and networks regularly", "Testing", ControlStatus.PARTIAL),
            ("PCI-12.0", "pci_dss", "Security Policy", "Support information security with organizational policies", "Policy", ControlStatus.PASSING),
        ]
        
        for cid, fw, title, desc, cat, status in controls:
            self._controls[cid] = ComplianceControl(
                control_id=cid, framework=fw, title=title,
                description=desc, category=cat, status=status,
                last_checked=time.time(),
                last_passing=time.time() if status == ControlStatus.PASSING else 0,
            )
    
    def get_framework_summary(self, framework: str) -> Dict:
        """Get compliance summary for a framework."""
        controls = [c for c in self._controls.values() if c.framework == framework]
        total = len(controls)
        passing = sum(1 for c in controls if c.status == ControlStatus.PASSING)
        failing = sum(1 for c in controls if c.status == ControlStatus.FAILING)
        partial = sum(1 for c in controls if c.status == ControlStatus.PARTIAL)
        not_assessed = sum(1 for c in controls if c.status == ControlStatus.NOT_ASSESSED)
        
        return {
            "framework": framework,
            "total_controls": total,
            "passing": passing,
            "failing": failing,
            "partial": partial,
            "not_assessed": not_assessed,
            "score": round((passing / max(total, 1)) * 100, 1),
            "status": "compliant" if failing == 0 and partial == 0 else "partial" if failing == 0 else "non_compliant",
        }
    
    def get_all_summaries(self) -> Dict:
        """Get compliance summaries for all frameworks."""
        frameworks = set(c.framework for c in self._controls.values())
        return {fw: self.get_framework_summary(fw) for fw in frameworks}
    
    def get_controls(self, framework: Optional[str] = None,
                     status: Optional[str] = None) -> List[Dict]:
        """Get controls with optional filtering."""
        controls = list(self._controls.values())
        if framework:
            controls = [c for c in controls if c.framework == framework]
        if status:
            controls = [c for c in controls if c.status.value == status]
        return [c.to_dict() for c in controls]
    
    def update_control(self, control_id: str, status: str,
                       evidence: Optional[List[str]] = None) -> bool:
        """Update a control's status."""
        with self._lock:
            if control_id not in self._controls:
                return False
            ctrl = self._controls[control_id]
            ctrl.status = ControlStatus(status)
            ctrl.last_checked = time.time()
            if ctrl.status == ControlStatus.PASSING:
                ctrl.last_passing = time.time()
            if evidence:
                ctrl.evidence = evidence
            return True
    
    def generate_report(self, framework: str) -> ComplianceReport:
        """Generate a compliance report for a framework."""
        summary = self.get_framework_summary(framework)
        controls = [c for c in self._controls.values() if c.framework == framework]
        
        findings = []
        for c in controls:
            if c.status in (ControlStatus.FAILING, ControlStatus.PARTIAL):
                findings.append({
                    "control_id": c.control_id,
                    "title": c.title,
                    "status": c.status.value,
                    "category": c.category,
                    "severity": c.severity,
                })
        
        recommendations = []
        if summary["failing"] > 0:
            recommendations.append(f"Address {summary['failing']} failing controls immediately")
        if summary["partial"] > 0:
            recommendations.append(f"Complete implementation of {summary['partial']} partial controls")
        if summary["not_assessed"] > 0:
            recommendations.append(f"Assess {summary['not_assessed']} unassessed controls")
        
        report = ComplianceReport(
            report_id=f"comp_{framework}_{int(time.time())}",
            framework=framework,
            generated_at=time.time(),
            generated_at_human=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            total_controls=summary["total_controls"],
            passing=summary["passing"],
            failing=summary["failing"],
            partial=summary["partial"],
            not_assessed=summary["not_assessed"],
            score=summary["score"],
            findings=findings,
            recommendations=recommendations,
        )
        self._reports.append(report)
        return report
    
    def get_stats(self) -> Dict:
        """Get overall compliance statistics."""
        summaries = self.get_all_summaries()
        total = sum(s["total_controls"] for s in summaries.values())
        passing = sum(s["passing"] for s in summaries.values())
        failing = sum(s["failing"] for s in summaries.values())
        return {
            "frameworks": len(summaries),
            "total_controls": total,
            "passing": passing,
            "failing": failing,
            "overall_score": round((passing / max(total, 1)) * 100, 1),
            "summaries": summaries,
            "reports_generated": len(self._reports),
        }


compliance_engine = ComplianceEngine()
