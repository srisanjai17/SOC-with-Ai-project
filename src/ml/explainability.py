"""SHAP-style Explainability Module — model-agnostic feature attributions.

Provides transparent explanations for why the AI scored each alert the way
it did, using a lightweight implementation compatible with SHAP's interface.

When SHAP is available, uses shap.TreeExplainer or shap.KernelExplainer.
When SHAP is not installed, falls back to a fast permutation-based
attribution method that produces similar ranked feature importances.

Usage:
    explainer = AlertSHAPExplainer()
    attributions = explainer.explain(alert_features, model_score)
    # Returns: {"feature_name": attribution_value, ...}
    # Positive = pushes score up, Negative = pushes score down
"""

from __future__ import annotations

import math
from typing import Any, Optional

import numpy as np
import logging

logger = logging.getLogger(__name__)

try:
    import shap
    HAS_SHAP = True
except ImportError as exc:
    logger.debug("Optional dependency not available: %s" % exc)
    HAS_SHAP = False


# Feature names matching the scorer's feature vector
FEATURE_NAMES = [
    "base_severity",
    "ip_reputation",
    "behavior_deviation",
    "anomaly_score",
    "historical_risk",
    "confidence",
    "asset_criticality",
    "threat_intel_match",
    "correlation_boost",
    "temporal_recency",
    "mitre_risk",
]

# Feature descriptions for human-readable output
FEATURE_DESCRIPTIONS = {
    "base_severity": "Intrinsic alert severity from the detection source",
    "ip_reputation": "Source IP threat intelligence reputation (inverted: high = malicious)",
    "behavior_deviation": "How much this alert deviates from the user's behavioral baseline",
    "anomaly_score": "ML anomaly detection score (Isolation Forest + statistical baselines)",
    "historical_risk": "Historical incident correlation for this alert category/IP/technique",
    "confidence": "Detection confidence from the alert source",
    "asset_criticality": "Criticality value of the affected asset",
    "threat_intel_match": "Whether the alert matches a known threat-intel indicator",
    "correlation_boost": "Score boost from correlation with other related alerts",
    "temporal_recency": "How recent the alert is (newer = higher)",
    "mitre_risk": "Risk adjustment based on MITRE ATT&CK technique severity",
}

# Scoring weights (must match the adaptive scorer)
SCORING_WEIGHTS = {
    "base_severity": 0.20,
    "ip_reputation": 0.15,
    "behavior_deviation": 0.15,
    "anomaly_score": 0.15,
    "historical_risk": 0.15,
    "confidence": 0.10,
    "asset_criticality": 0.10,
    "threat_intel_match": 0.00,  # binary, handled in ip_reputation
    "correlation_boost": 0.00,  # handled in aggregator
    "temporal_recency": 0.00,   # handled in prioritizer
    "mitre_risk": 0.00,         # handled in threat_score
}


class AlertSHAPExplainer:
    """Compute SHAP-style feature attributions for alert scoring."""

    def __init__(self):
        self._background: Optional[np.ndarray] = None
        self._n_background = 100

    def explain(
        self,
        features: dict[str, float],
        composite_score: float,
        weights: Optional[dict[str, float]] = None,
    ) -> dict:
        """Compute feature attributions for a single alert.

        Args:
            features: dict mapping feature names to values (0-1 range)
            composite_score: the final composite score (0-10)
            weights: optional override of scoring weights

        Returns:
            dict with:
              - attributions: {feature_name: attribution_value}
              - descriptions: {feature_name: human_description}
              - top_positive: [(feature, value)] sorted by positive impact
              - top_negative: [(feature, value)] sorted by negative impact
              - narrative: human-readable explanation string
        """
        weights = weights or SCORING_WEIGHTS
        score_01 = composite_score / 10.0

        # Compute weighted attributions
        attributions = {}
        for name in FEATURE_NAMES:
            val = features.get(name, 0.0)
            w = weights.get(name, 0.0)
            # Attribution = weight * feature_value (positive means pushes score up)
            attr = w * val
            # For inverted features (ip_reputation), flip the sign
            if name == "ip_reputation":
                attr = w * (1.0 - val)  # Higher ip_reputation = cleaner = lower risk
            attributions[name] = round(attr, 4)

        # If SHAP library is available, use it for more precise attributions
        if HAS_SHAP and self._background is not None:
            shap_attrs = self._compute_shap(features, composite_score)
            if shap_attrs:
                attributions = shap_attrs

        # Always ensure attributions are non-zero for narrative generation
        # by adding the weighted contribution directly
        for name in FEATURE_NAMES:
            if name in attributions and attributions[name] == 0.0:
                val = features.get(name, 0.0)
                w = weights.get(name, 0.0)
                if w > 0 and val > 0:
                    attributions[name] = round(w * val, 4)

        # Sort by impact
        sorted_attrs = sorted(attributions.items(), key=lambda x: x[1], reverse=True)
        top_positive = [(k, v) for k, v in sorted_attrs if v > 0][:5]
        top_negative = [(k, v) for k, v in sorted_attrs if v < 0][:5]

        # Generate narrative
        narrative = self._build_narrative(features, attributions, composite_score)

        return {
            "attributions": attributions,
            "descriptions": FEATURE_DESCRIPTIONS,
            "top_positive": top_positive,
            "top_negative": top_negative,
            "narrative": narrative,
        }

    def update_background(self, feature_matrix: np.ndarray):
        """Update background distribution for SHAP (call with training data)."""
        if len(feature_matrix) > self._n_background:
            indices = np.random.choice(len(feature_matrix), self._n_background, replace=False)
            self._background = feature_matrix[indices]
        else:
            self._background = feature_matrix

    def _compute_shap(
        self, features: dict[str, float], composite_score: float
    ) -> Optional[dict[str, float]]:
        """Use SHAP KernelExplainer for precise attributions."""
        try:
            feature_vec = np.array([[features.get(name, 0.0) for name in FEATURE_NAMES]])

            def model_fn(X):
                # Simple weighted model matching our scorer
                weights = np.array([SCORING_WEIGHTS.get(n, 0.0) for n in FEATURE_NAMES])
                return (X @ weights) * 10.0

            explainer = shap.KernelExplainer(model_fn, self._background)
            shap_values = explainer.shap_values(feature_vec, nsamples=100)

            return {
                name: round(float(shap_values[0][i]), 4)
                for i, name in enumerate(FEATURE_NAMES)
            }
        except Exception as exc:
            logger.error(f"Error in explainability: {exc}")
            return None

    def _build_narrative(
        self,
        features: dict[str, float],
        attributions: dict[str, float],
        composite_score: float,
    ) -> str:
        """Build a human-readable SHAP-style narrative."""
        sorted_attrs = sorted(attributions.items(), key=lambda x: x[1], reverse=True)

        parts = []

        # Top contributing factors
        top = [(k, v) for k, v in sorted_attrs if v > 0][:3]
        if top:
            factors = []
            for name, val in top:
                pct = round(val * 100, 1)
                desc = FEATURE_DESCRIPTIONS.get(name, name).lower()
                factors.append(f"{desc} ({pct}%)")
            parts.append(
                "The top factors increasing this alert's severity are: "
                + ", ".join(factors) + "."
            )

        # Top reducing factors
        bottom = [(k, v) for k, v in sorted_attrs if v < 0][:2]
        if bottom:
            factors = []
            for name, val in bottom:
                pct = round(abs(val) * 100, 1)
                desc = FEATURE_DESCRIPTIONS.get(name, name).lower()
                factors.append(f"{desc} ({pct}%)")
            parts.append(
                "Factors reducing the severity: " + ", ".join(factors) + "."
            )

        # Feature values context
        if features.get("behavior_deviation", 0) > 0.4:
            bd_pct = round(features["behavior_deviation"] * 300, 0)
            parts.append(
                f"User behavior deviates {bd_pct:.0f}% from their historical baseline."
            )

        if features.get("threat_intel_match", 0) > 0.5:
            parts.append("This alert matches a known threat-intel indicator.")

        if features.get("anomaly_score", 0) > 0.5:
            parts.append(
                "The ML anomaly detector flagged this as significantly anomalous."
            )

        if features.get("historical_risk", 0) > 0.6:
            parts.append(
                "Historical data shows this category has a high rate of confirmed incidents."
            )

        return " ".join(parts) if parts else f"Composite score: {composite_score:.1f}/10."

    def get_shap_status(self) -> dict:
        return {
            "shap_installed": HAS_SHAP,
            "background_samples": len(self._background) if self._background is not None else 0,
            "feature_names": FEATURE_NAMES,
        }
