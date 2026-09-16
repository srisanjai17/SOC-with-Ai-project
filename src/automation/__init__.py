"""Automation & ROI — SOAR orchestration, generative AI reports, and audit evidence.

Provides:
1. Real-time automation triggers with containment actions
2. Generative AI incident reports with narrative summaries
3. Audit-ready evidence packages for compliance
"""

from .automation_engine import AutomationEngine
from .ai_reporter import GenerativeAIReporter
from .audit_evidence import AuditEvidencePackage

__all__ = ["AutomationEngine", "GenerativeAIReporter", "AuditEvidencePackage"]
