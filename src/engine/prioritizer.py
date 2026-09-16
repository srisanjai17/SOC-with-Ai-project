"""AI Prioritization Engine — scores every alert on five dimensions.

The five scores are combined into a single composite (0-10) that determines
how quickly an analyst should look at the alert.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone

from src.models import Alert, AlertSeverity, PriorityScore


class AlertPrioritizer:
    """Compute a multi-dimensional priority score for an alert."""

    # Weights for the composite score (must sum to 1.0)
    WEIGHTS = {
        "threat": 0.30,
        "asset": 0.20,
        "confidence": 0.25,
        "correlation": 0.15,
        "temporal": 0.10,
    }

    SEVERITY_MAP = {
        AlertSeverity.CRITICAL: 1.0,
        AlertSeverity.HIGH: 0.75,
        AlertSeverity.MEDIUM: 0.50,
        AlertSeverity.LOW: 0.25,
        AlertSeverity.INFO: 0.10,
    }

    # High-risk MITRE techniques get a bump
    HIGH_RISK_TECHNIQUES = {
        "T1059",  # Command and Scripting Interpreter
        "T1078",  # Valid Accounts
        "T1190",  # Exploit Public-Facing Application
        "T1566",  # Phishing
        "T1048",  # Exfiltration Over Alternative Protocol
        "T1003",  # OS Credential Dumping
        "T1055",  # Process Injection
        "T1486",  # Data Encrypted for Impact
        "T1489",  # Service Stop
        "T1562",  # Impair Defenses
        "T1071",  # Application Layer Protocol (C2)
    }

    def score(self, alert: Alert) -> PriorityScore:
        threat = self._threat_score(alert)
        asset = self._asset_score(alert)
        confidence = self._confidence_score(alert)
        correlation = 0.0  # placeholder, set externally
        temporal = self._temporal_score(alert)

        composite = self._composite(threat, asset, confidence, correlation, temporal)

        return PriorityScore(
            threat_score=round(threat, 3),
            asset_score=round(asset, 3),
            confidence_score=round(confidence, 3),
            correlation_score=round(correlation, 3),
            temporal_score=round(temporal, 3),
            composite=round(composite, 2),
        )

    # ------------------------------------------------------------------
    # Dimension scorers
    # ------------------------------------------------------------------

    def _threat_score(self, alert: Alert) -> float:
        """Intrinsic severity of the threat."""
        base = self.SEVERITY_MAP.get(alert.severity, 0.5)

        # MITRE technique bump
        technique = alert.metadata.mitre_technique or ""
        if any(technique.startswith(t) for t in self.HIGH_RISK_TECHNIQUES):
            base = min(1.0, base + 0.15)

        # Threat-intel match is a strong signal
        if alert.threat_intel_match:
            base = min(1.0, base + 0.20)

        # Category-based adjustments
        CRITICAL_CATEGORIES = {"data_exfiltration", "lateral_movement", "credential_access", "supply_chain", "insider_threat"}
        if alert.category in CRITICAL_CATEGORIES:
            base = min(1.0, base + 0.10)

        return base

    def _asset_score(self, alert: Alert) -> float:
        """How critical is the affected asset?"""
        return alert.asset_criticality

    def _confidence_score(self, alert: Alert) -> float:
        """How reliable is this alert? (reduces noise from noisy rules)"""
        conf = alert.confidence

        # Boost if confirmed true positive from prior investigation
        if alert.is_known_true_positive is True:
            conf = min(1.0, conf + 0.30)
        elif alert.is_known_true_positive is False:
            conf = max(0.0, conf - 0.40)

        return conf

    def _temporal_score(self, alert: Alert) -> float:
        """Recency and burst detection — alerts during active incidents rank higher."""
        now = datetime.now(timezone.utc)
        ts = alert.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        age_hours = max((now - ts).total_seconds() / 3600, 0)

        # Exponential decay: recent = high, old = low
        recency = math.exp(-age_hours / 24.0)

        # If the alert is < 1 hour old it gets a small burst bonus
        if age_hours < 1:
            recency = min(1.0, recency + 0.10)

        return recency

    # ------------------------------------------------------------------
    # Composite
    # ------------------------------------------------------------------

    def _composite(
        self,
        threat: float,
        asset: float,
        confidence: float,
        correlation: float,
        temporal: float,
    ) -> float:
        raw = (
            threat * self.WEIGHTS["threat"]
            + asset * self.WEIGHTS["asset"]
            + confidence * self.WEIGHTS["confidence"]
            + correlation * self.WEIGHTS["correlation"]
            + temporal * self.WEIGHTS["temporal"]
        )
        # Scale to 0-10
        return raw * 10.0
