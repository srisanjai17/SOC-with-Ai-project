"""Trust & Explainability — analyst-facing confidence and transparency modules.

Provides:
1. Analyst Trust Engine — tracks explanation quality and analyst agreement
2. Confidence Breakdown — per-model confidence for each alert
3. Explanation Audit Log — records every explanation and analyst response
4. Trust Score — aggregate metric of system reliability
"""

from .trust_engine import AnalystTrustEngine, ConfidenceBreakdown, ExplanationAuditLog

__all__ = ["AnalystTrustEngine", "ConfidenceBreakdown", "ExplanationAuditLog"]
