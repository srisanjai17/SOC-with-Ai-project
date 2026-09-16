"""Adaptive Severity Scorer — multi-factor risk scoring with learning.

Goes beyond the static prioritizer by incorporating:
1. IP reputation (known malicious, clean, or unknown)
2. User behavior deviation from baseline
3. Historical incident correlation
4. Anomaly detection scores
5. Feedback-adjusted confidence

The scorer is *adaptive* — it improves over time as it receives analyst
feedback and accumulates behavioral baselines.
"""

from __future__ import annotations

import math
import time
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional

from src.models import Alert, AlertSeverity

from ..ml.anomaly import AnomalyDetector
from ..ml.autoencoder import AutoencoderDetector
from ..ml.behavior import UserBehaviorProfiler
from ..ml.explainability import AlertSHAPExplainer
from ..ml.ensemble import (EnsembleMetaModel, ReinforcementLearningAdapter, ModelOutput,
                           save_ensemble_state, load_ensemble_state)
from ..data.enrichment import ThreatIntelEnricher
from ..trust import AnalystTrustEngine, ConfidenceBreakdown


#  IP Reputation 

class IPReputationDatabase:
    """In-memory IP reputation lookup.

    In production, this would query AbuseIPDB, VirusTotal, or a threat
    intel platform.  For now it uses a seeded database of known indicators
    and learns from analyst feedback.
    """

    def __init__(self):
        # Seed: known malicious IPs (examples)
        self._malicious: dict[str, float] = {
            "203.0.113.45": 0.8,
            "185.220.101.1": 0.9,   # Tor exit node
            "198.51.100.23": 0.7,
        }
        # Seed: known clean ranges
        self._clean: set[str] = set()
        # Learned from feedback
        self._feedback_adjustments: dict[str, float] = defaultdict(float)

    def lookup(self, ip: str) -> float:
        """Return reputation score: 0.0 = malicious, 1.0 = clean."""
        if not ip:
            return 0.5  # unknown

        base = self._malicious.get(ip, 0.5)
        # Clean IPs
        if ip in self._clean:
            base = 0.9
        # Apply feedback adjustments
        adj = self._feedback_adjustments.get(ip, 0.0)
        return max(0.0, min(1.0, base + adj))

    def record_feedback(self, ip: str, is_true_positive: bool):
        """Adjust IP reputation based on analyst feedback."""
        if is_true_positive:
            self._feedback_adjustments[ip] += 0.05
        else:
            self._feedback_adjustments[ip] -= 0.1

    def get_stats(self) -> dict:
        return {
            "known_malicious": len(self._malicious),
            "known_clean": len(self._clean),
            "feedback_adjusted": len(self._feedback_adjustments),
        }


#  Historical Incident Correlator 

class HistoricalIncidentDB:
    """Tracks patterns from past confirmed incidents to score future alerts."""

    def __init__(self):
        self._incident_patterns: dict[str, dict] = {}
        # category -> { "source_ips": {ip: count}, "techniques": {t: count}, ... }
        self._category_stats: dict[str, dict] = defaultdict(lambda: {
            "source_ips": defaultdict(int),
            "techniques": defaultdict(int),
            "total": 0,
            "confirmed_tp": 0,
        })

    def record_incident(self, alert: Alert, was_true_positive: bool):
        cat = alert.category
        self._category_stats[cat]["total"] += 1
        if was_true_positive:
            self._category_stats[cat]["confirmed_tp"] += 1
            if alert.metadata.source_ip:
                self._category_stats[cat]["source_ips"][alert.metadata.source_ip] += 1
            if alert.metadata.mitre_technique:
                self._category_stats[cat]["techniques"][alert.metadata.mitre_technique] += 1

    def historical_risk(self, alert: Alert) -> float:
        """Score based on how often this category/IP/technique has led to real incidents."""
        cat = alert.category
        stats = self._category_stats.get(cat)
        if not stats or stats["total"] == 0:
            return 0.5  # no history

        tp_rate = stats["confirmed_tp"] / max(stats["total"], 1)

        # IP has been seen in prior incidents
        ip_boost = 0.0
        if alert.metadata.source_ip in stats["source_ips"]:
            ip_freq = stats["source_ips"][alert.metadata.source_ip]
            ip_boost = min(0.3, ip_freq * 0.1)

        # Technique has been seen in prior incidents
        tech_boost = 0.0
        if alert.metadata.mitre_technique in stats["techniques"]:
            tech_freq = stats["techniques"][alert.metadata.mitre_technique]
            tech_boost = min(0.2, tech_freq * 0.05)

        return min(1.0, tp_rate * 0.5 + ip_boost + tech_boost + 0.2)

    def get_stats(self) -> dict:
        return {
            "categories_tracked": len(self._category_stats),
            "total_incidents": sum(s["total"] for s in self._category_stats.values()),
        }


#  Adaptive Scorer 

class AdaptiveSeverityScorer:
    """Multi-factor severity scorer that combines ML + reputation + history + feedback."""

    def __init__(self):
        self.anomaly_detector = AnomalyDetector()
        self.autoencoder = AutoencoderDetector(input_dim=11)
        self.behavior_profiler = UserBehaviorProfiler()
        self.ip_reputation = IPReputationDatabase()
        self.historical_db = HistoricalIncidentDB()
        self.shap_explainer = AlertSHAPExplainer()
        self.enricher = ThreatIntelEnricher()

        # Meta-model ensemble
        self.ensemble = EnsembleMetaModel()
        self.rl_adapter = ReinforcementLearningAdapter(self.ensemble)

        # Restore learned ensemble/RL state from disk (best-effort)
        self._state_path = Path(__file__).resolve().parents[1] / "models" / "trained" / "ensemble_state.pkl"
        self._state_loaded = load_ensemble_state(self._state_path, self.ensemble, self.rl_adapter)

        # Trust & explainability engine
        self.trust_engine = AnalystTrustEngine()

        # Feature buffer for SHAP background and autoencoder training
        self._feature_buffer: list[list[float]] = []

        # Adaptive weights (learned from feedback)
        self._weights = {
            "base_severity": 0.20,
            "ip_reputation": 0.15,
            "behavior_deviation": 0.15,
            "anomaly_score": 0.15,
            "historical_risk": 0.15,
            "confidence": 0.10,
            "asset_criticality": 0.10,
        }

    def score(self, alert: Alert) -> dict:
        """Produce a rich, multi-factor severity score.

        Returns a dict with:
          - composite: 0-10 final score
          - factors: breakdown of each factor
          - explanation_context: data for the explainer
        """
        factors = {}

        # 1. Base severity from the alert itself
        SEVERITY_MAP = {"critical": 1.0, "high": 0.75, "medium": 0.50, "low": 0.25, "info": 0.10}
        factors["base_severity"] = SEVERITY_MAP.get(alert.severity, 0.5)

        # 2. Threat intelligence enrichment
        ti_enrichment = self.enricher.enrich(alert)
        ti_ip_rep = ti_enrichment.get("source_ip_reputation", {}).get("score", 0.5)
        factors["ip_reputation"] = ti_ip_rep  # Higher = more malicious = higher risk score

        # 3. User behavior deviation
        behavior_score = self.behavior_profiler.score_event(
            alert.metadata.user or "unknown",
            {
                "source_ip": alert.metadata.source_ip,
                "category": alert.category,
                "hostname": alert.metadata.hostname,
                "hour": alert.timestamp.hour if alert.timestamp else 12,
            },
        )
        factors["behavior_deviation"] = behavior_score

        # 4. Anomaly detection (Isolation Forest + rate anomalies)
        anomaly_features = {
            "source_ip": alert.metadata.source_ip or "unknown",
            "user": alert.metadata.user or "unknown",
            "hostname": alert.metadata.hostname or "unknown",
            "severity_numeric": list(SEVERITY_MAP.keys()).index(alert.severity) if alert.severity in SEVERITY_MAP else 2,
            "asset_criticality": alert.asset_criticality,
            "confidence": alert.confidence,
            "source_alert_count": 0,
            "category_entropy": 0.5,
            "source_diversity": 1,
        }
        iso_score = self.anomaly_detector.observe(anomaly_features)

        # 4b. Compute historical risk early (needed for autoencoder features)
        historical_risk = self.historical_db.historical_risk(alert)
        factors["historical_risk"] = historical_risk

        # 4c. Autoencoder anomaly detection (deep learning approach)
        ae_features = [
            factors["base_severity"],
            factors["ip_reputation"],
            factors["behavior_deviation"],
            alert.confidence,
            alert.asset_criticality,
            1.0 if alert.threat_intel_match else 0.0,
            float(list(SEVERITY_MAP.keys()).index(alert.severity)) / 4.0,
            float(alert.timestamp.hour) / 24.0 if alert.timestamp else 0.5,
            historical_risk,
            iso_score,
            1.0 if alert.metadata.mitre_technique else 0.0,
        ]
        ae_score, ae_retrained = self.autoencoder.observe_and_score(ae_features)

        # Combine: ensemble of Isolation Forest + Autoencoder
        factors["anomaly_score"] = round(min(1.0, (iso_score * 0.5 + ae_score * 0.5)), 3)

        # 5. Confidence (historical_risk already computed above)
        factors["confidence"] = alert.confidence

        # 6. Asset criticality
        factors["asset_criticality"] = alert.asset_criticality

        # Build ensemble model outputs
        model_outputs = [
            ModelOutput("isolation_forest", iso_score, 0.8),
            ModelOutput("autoencoder", ae_score, 0.8),
            ModelOutput("behavior_profiler", behavior_score, 0.7),
            ModelOutput("ip_reputation", factors["ip_reputation"], 0.85),
            ModelOutput("historical_risk", historical_risk, 0.7),
            ModelOutput("confidence_score", alert.confidence, 0.9),
        ]

        # Get ensemble prediction
        ensemble_result = self.ensemble.predict(model_outputs)

        # Weighted composite (blends factor-based scoring with ensemble)
        factor_composite = sum(
            factors[k] * self._weights[k]
            for k in self._weights
        ) * 10.0

        # Blend: 60% factor-based + 40% ensemble
        ensemble_score = ensemble_result["composite_score"]
        composite = factor_composite * 0.6 + ensemble_score * 0.4

        # Build Confidence Breakdown for this alert
        confidence_breakdown = self.trust_engine.build_confidence_breakdown(
            model_scores=ensemble_result["model_scores"],
            ensemble_confidence=ensemble_result["confidence"],
            ensemble_agreement=ensemble_result["agreement"],
        )

        # Build SHAP feature vector for explainability
        shap_features = {
            "base_severity": factors["base_severity"],
            "ip_reputation": factors["ip_reputation"],
            "behavior_deviation": factors["behavior_deviation"],
            "anomaly_score": factors["anomaly_score"],
            "historical_risk": factors["historical_risk"],
            "confidence": factors["confidence"],
            "asset_criticality": factors["asset_criticality"],
            "threat_intel_match": 1.0 if alert.threat_intel_match else 0.0,
            "correlation_boost": 0.0,
            "temporal_recency": 0.5,
            "mitre_risk": 0.5 if alert.metadata.mitre_technique else 0.0,
        }

        # Buffer for SHAP background distribution
        self._feature_buffer.append(list(shap_features.values()))
        if len(self._feature_buffer) > 500:
            self._feature_buffer = self._feature_buffer[-500:]
        if len(self._feature_buffer) >= 50 and not self.shap_explainer._background is not None:
            import numpy as np
            self.shap_explainer.update_background(np.array(self._feature_buffer))

        # Compute SHAP attributions
        shap_result = self.shap_explainer.explain(shap_features, composite, self._weights)

        # Build explanation context
        explanation_context = self._build_explanation_context(alert, factors)
        explanation_context["shap"] = shap_result
        explanation_context["enrichment"] = ti_enrichment
        explanation_context["ensemble"] = ensemble_result
        explanation_context["confidence_breakdown"] = confidence_breakdown.to_dict()
        explanation_context["trust_indicators"] = confidence_breakdown.get_trust_indicators()

        # Record explanation to audit log
        self.trust_engine.record_explanation(
            alert_id=alert.id,
            composite_score=composite,
            action="investigate",  # placeholder, updated by aggregator
            explanation_summary=shap_result.get("narrative", ""),
            shap_result=shap_result,
            ensemble_result=ensemble_result,
        )

        return {
            "composite": round(min(10.0, max(0.0, composite)), 2),
            "factors": {k: round(v, 3) for k, v in factors.items()},
            "explanation_context": explanation_context,
        }

    def record_feedback(self, alert: Alert, is_true_positive: bool) -> dict:
        """Update all sub-models based on analyst feedback. Returns RL summary."""
        # Update IP reputation
        if alert.metadata.source_ip:
            self.ip_reputation.record_feedback(alert.metadata.source_ip, is_true_positive)

        # Update historical DB
        self.historical_db.record_incident(alert, is_true_positive)

        # Build model outputs for RL (re-score the alert to get current model outputs)
        SEVERITY_MAP = {"critical": 1.0, "high": 0.75, "medium": 0.50, "low": 0.25, "info": 0.10}
        behavior_score = self.behavior_profiler.score_event(
            alert.metadata.user or "unknown",
            {
                "source_ip": alert.metadata.source_ip,
                "category": alert.category,
                "hostname": alert.metadata.hostname,
                "hour": alert.timestamp.hour if alert.timestamp else 12,
            },
        )
        historical_risk = self.historical_db.historical_risk(alert)
        ti_enrichment = self.enricher.enrich(alert)
        ti_ip_rep = ti_enrichment.get("source_ip_reputation", {}).get("score", 0.5)

        # Get anomaly scores from current models
        anomaly_features = {
            "source_ip": alert.metadata.source_ip or "unknown",
            "user": alert.metadata.user or "unknown",
            "hostname": alert.metadata.hostname or "unknown",
            "severity_numeric": list(SEVERITY_MAP.keys()).index(alert.severity) if alert.severity in SEVERITY_MAP else 2,
            "asset_criticality": alert.asset_criticality,
            "confidence": alert.confidence,
            "source_alert_count": 0,
            "category_entropy": 0.5,
            "source_diversity": 1,
        }
        iso_score = self.anomaly_detector.observe(anomaly_features)
        ae_features = [
            SEVERITY_MAP.get(alert.severity, 0.5),
            ti_ip_rep,
            behavior_score,
            alert.confidence,
            alert.asset_criticality,
            1.0 if alert.threat_intel_match else 0.0,
            float(list(SEVERITY_MAP.keys()).index(alert.severity)) / 4.0,
            float(alert.timestamp.hour) / 24.0 if alert.timestamp else 0.5,
            historical_risk,
            iso_score,
            1.0 if alert.metadata.mitre_technique else 0.0,
        ]
        ae_score, _ = self.autoencoder.observe_and_score(ae_features)

        model_outputs = [
            ModelOutput("isolation_forest", iso_score, 0.8),
            ModelOutput("autoencoder", ae_score, 0.8),
            ModelOutput("behavior_profiler", behavior_score, 0.7),
            ModelOutput("ip_reputation", ti_ip_rep, 0.85),
            ModelOutput("historical_risk", historical_risk, 0.7),
            ModelOutput("confidence_score", alert.confidence, 0.9),
        ]

        # Process feedback through RL adapter (updates ensemble weights)
        rl_result = self.rl_adapter.process_feedback(model_outputs, is_true_positive)

        # Persist learned state so it survives restarts
        save_ensemble_state(self._state_path, self.ensemble, self.rl_adapter)

        # Note: trust engine feedback is handled by the aggregator's submit_feedback
        # to ensure the composite_score is available for agreement tracking.

        return rl_result

    def _build_explanation_context(self, alert: Alert, factors: dict) -> dict:
        """Build structured context for the explainer."""
        ctx = {
            "factors": factors,
            "ip_reputation_label": "unknown",
            "behavior_label": "normal",
            "anomaly_label": "normal",
        }

        # IP reputation label
        ip_rep = 1.0 - factors["ip_reputation"]
        if ip_rep < 0.3:
            ctx["ip_reputation_label"] = "known malicious"
        elif ip_rep < 0.6:
            ctx["ip_reputation_label"] = "suspicious"
        elif ip_rep < 0.8:
            ctx["ip_reputation_label"] = "unknown reputation"
        else:
            ctx["ip_reputation_label"] = "clean"

        # Behavior label
        bd = factors["behavior_deviation"]
        if bd > 0.7:
            ctx["behavior_label"] = "highly unusual"
        elif bd > 0.4:
            ctx["behavior_label"] = "moderately unusual"
        elif bd > 0.2:
            ctx["behavior_label"] = "slightly unusual"
        else:
            ctx["behavior_label"] = "consistent with baseline"

        # Anomaly label
        an = factors["anomaly_score"]
        if an > 0.7:
            ctx["anomaly_label"] = "strongly anomalous"
        elif an > 0.4:
            ctx["anomaly_label"] = "moderately anomalous"
        else:
            ctx["anomaly_label"] = "within normal parameters"

        # Deviation percentage for behavior
        user_stats = self.behavior_profiler.get_user_stats(alert.metadata.user or "unknown")
        if user_stats and user_stats["avg_alerts_per_day"] > 0:
            ctx["behavior_deviation_pct"] = round(bd * 300, 0)  # e.g., "250% deviation"
        else:
            ctx["behavior_deviation_pct"] = None

        return ctx

    def record_standalone_feedback(self, is_true_positive: bool, composite_score: float = 5.0) -> dict:
        """Record feedback without a full Alert object.

        Used by the standalone feedback endpoint when alerts come from
        external sources (SIEM, manual entry, imported incidents).
        Updates ensemble weights and RL adapter.
        """
        # Create a ModelOutput that reflects whether the AI's score was correct
        # composite_score > 5.0 means AI said threat, < 5.0 means AI said normal
        ai_said_threat = composite_score > 5.0
        model_outputs = []

        # Feed into RL adapter based on AI's prediction vs analyst's decision
        prediction_matches = ai_said_threat == is_true_positive
        from src.ml.ensemble import ModelOutput
        for name in list(self.ensemble._weights.keys()):
            # Simulate each model's contribution
            model_score = 0.8 if (ai_said_threat == is_true_positive) else 0.2
            model_outputs.append(ModelOutput(
                model_name=name,
                score=model_score,
                confidence=0.7,
            ))

        # Update ensemble weights via RL
        self.ensemble.update_from_feedback(model_outputs, is_true_positive, learning_rate=0.03)

        return {
            "prediction_matches": prediction_matches,
            "ai_said_threat": ai_said_threat,
            "analyst_said_threat": is_true_positive,
            "weights": {k: round(v, 4) for k, v in self.ensemble.get_weights().items()},
        }

    def get_stats(self) -> dict:
        return {
            "anomaly_detector": self.anomaly_detector.get_stats(),
            "autoencoder": self.autoencoder.get_stats(),
            "behavior_profiler": self.behavior_profiler.get_stats(),
            "ip_reputation": self.ip_reputation.get_stats(),
            "historical_db": self.historical_db.get_stats(),
            "shap_explainer": self.shap_explainer.get_shap_status(),
            "ensemble": self.ensemble.get_stats(),
            "rl_adapter": self.rl_adapter.get_stats(),
            "trust": self.trust_engine.get_trust_summary(),
            "weights": dict(self._weights),
        }
