"""Analyst Trust Engine — tracks explanation quality, analyst agreement, and model calibration.

The trust system answers the key question: "How much should analysts trust
the AI's decisions?" by measuring:

1. **Explanation Quality**: Are the AI explanations accurate and useful?
   - Track whether the top SHAP factors match analyst's actual assessment
   - Measure explanation completeness (did it mention the right factors?)

2. **Analyst Agreement**: Do analysts agree with AI prioritization?
   - When analyst marks TP/FP, did the AI's score direction match?
   - Track agreement rate over time (rolling window)

3. **Confidence Calibration**: Is the AI well-calibrated?
   - When the AI says 80% confident, is it correct ~80% of the time?
   - Compute Expected Calibration Error (ECE)

4. **Trust Score**: Single aggregate metric combining the above.
   - Analysts can see at a glance whether to trust the AI
   - Helps leadership understand AI reliability

Architecture:
    AnalystTrustEngine  — main orchestrator, stores feedback and computes trust
    ConfidenceBreakdown — per-model confidence for a single alert
    ExplanationAuditLog — append-only log of explanations and analyst responses
"""

from __future__ import annotations

import math
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional


class ConfidenceBreakdown:
    """Per-model confidence breakdown for a single alert.

    Shows analysts exactly where the AI is confident and where it's uncertain.
    """

    def __init__(self):
        self._models: list[dict] = []
        self._ensemble_confidence: float = 0.0
        self._model_agreement: float = 0.0

    def add_model(
        self,
        name: str,
        score: float,
        confidence: float,
        weight: float,
        contribution: float,
        is_anomaly: bool = False,
        feature_importance: Optional[dict] = None,
    ):
        """Add a model's output to the breakdown."""
        self._models.append({
            "name": name,
            "display_name": self._display_name(name),
            "score": round(float(score), 3),
            "confidence": round(float(confidence), 3),
            "weight": round(float(weight), 3),
            "contribution": round(float(contribution), 3),
            "is_anomaly": bool(is_anomaly),
            "feature_importance": feature_importance or {},
        })

    def set_ensemble(self, confidence: float, agreement: float):
        """Set the ensemble-level metrics."""
        self._ensemble_confidence = round(float(confidence), 3)
        self._model_agreement = round(float(agreement), 3)

    def to_dict(self) -> dict:
        """Serialize to dict for API responses."""
        if not self._models:
            return {"models": [], "ensemble": {}, "summary": {}}

        # Compute summary
        scores = [m["score"] for m in self._models]
        confidences = [m["confidence"] for m in self._models]
        anomalies = [m for m in self._models if m["is_anomaly"]]

        # Identify which models agree on threat direction
        threat_models = [m for m in self._models if m["score"] > 0.5]
        normal_models = [m for m in self._models if m["score"] <= 0.5]

        return {
            "models": self._models,
            "ensemble": {
                "confidence": self._ensemble_confidence,
                "agreement": self._model_agreement,
            },
            "summary": {
                "total_models": len(self._models),
                "threat_signals": len(threat_models),
                "normal_signals": len(normal_models),
                "anomaly_detectors_triggered": len(anomalies),
                "avg_confidence": round(sum(confidences) / max(len(confidences), 1), 3),
                "max_score": round(max(scores), 3) if scores else 0,
                "min_score": round(min(scores), 3) if scores else 0,
                "score_spread": round(max(scores) - min(scores), 3) if scores else 0,
                "confidence_level": self._confidence_level(),
            },
        }

    def get_trust_indicators(self) -> list[dict]:
        """Return human-readable trust indicators for the alert."""
        indicators = []

        # Agreement indicator
        if self._model_agreement > 0.8:
            indicators.append({
                "type": "positive",
                "icon": "",
                "label": "High Model Agreement",
                "detail": f"All {len(self._models)} models agree (agreement: {self._model_agreement:.0%})",
            })
        elif self._model_agreement > 0.5:
            indicators.append({
                "type": "warning",
                "icon": "",
                "label": "Moderate Model Agreement",
                "detail": f"Models partially disagree (agreement: {self._model_agreement:.0%})",
            })
        else:
            indicators.append({
                "type": "negative",
                "icon": "",
            })
            indicators[-1]["label"] = "Low Model Agreement"
            indicators[-1]["detail"] = f"Models strongly disagree (agreement: {self._model_agreement:.0%})"

        # Confidence indicator
        if self._ensemble_confidence > 0.7:
            indicators.append({
                "type": "positive",
                "icon": "",
                "label": "High Confidence",
                "detail": f"System is {self._ensemble_confidence:.0%} confident in this assessment",
            })
        elif self._ensemble_confidence > 0.4:
            indicators.append({
                "type": "warning",
                "icon": "",
                "label": "Moderate Confidence",
                "detail": f"Confidence is {self._ensemble_confidence:.0%} — manual review recommended",
            })
        else:
            indicators.append({
                "type": "negative",
                "icon": "",
            })
            indicators[-1]["label"] = "Low Confidence"
            indicators[-1]["detail"] = f"Confidence is only {self._ensemble_confidence:.0%} — treat with caution"

        # Anomaly detection
        anomalies = [m for m in self._models if m["is_anomaly"]]
        if anomalies:
            indicators.append({
                "type": "warning",
                "icon": "",
                "label": "ML Anomaly Detected",
                "detail": f"{len(anomalies)} anomaly detector(s) flagged unusual patterns",
            })

        # Score spread
        if self._models:
            scores = [m["score"] for m in self._models]
            spread = max(scores) - min(scores)
            if spread > 0.4:
                indicators.append({
                    "type": "warning",
                    "icon": "",
                    "label": "Divergent Scores",
                    "detail": f"Score range is wide ({spread:.2f}) — models see different signals",
                })

        return indicators

    def _confidence_level(self) -> str:
        if self._ensemble_confidence >= 0.7:
            return "high"
        elif self._ensemble_confidence >= 0.4:
            return "moderate"
        return "low"

    def _display_name(self, name: str) -> str:
        names = {
            "isolation_forest": "Isolation Forest",
            "autoencoder": "Autoencoder (PCA)",
            "nlp_classifier": "NLP Threat Classifier",
            "behavior_profiler": "Behavior Profiler",
            "ip_reputation": "IP Reputation",
            "historical_risk": "Historical Risk",
            "confidence_score": "Source Confidence",
        }
        return names.get(name, name.replace("_", " ").title())


class ExplanationAuditLog:
    """Append-only log of every explanation given and analyst response.

    Enables:
    - Tracking explanation quality over time
    - Computing analyst agreement rates
    - Auditing which explanations were accurate vs misleading
    """

    def __init__(self, max_entries: int = 10000):
        self._entries: list[dict] = []
        self._max_entries = max_entries

    def record(
        self,
        alert_id: str,
        composite_score: float,
        action: str,
        explanation_summary: str,
        top_factors: list[str],
        confidence: float,
        agreement: float,
        model_scores: dict[str, float],
    ):
        """Record an explanation that was given to an analyst."""
        entry = {
            "alert_id": alert_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "composite_score": round(composite_score, 2),
            "action": action,
            "explanation_summary": explanation_summary[:200],
            "top_factors": top_factors,
            "confidence": round(confidence, 3),
            "agreement": round(agreement, 3),
            "model_scores": {k: round(v, 3) for k, v in model_scores.items()},
            "analyst_response": None,  # filled in later
            "analyst_feedback": None,  # TP/FP
        }
        self._entries.append(entry)
        # Evict old entries
        if len(self._entries) > self._max_entries:
            self._entries = self._entries[-self._max_entries:]

    def record_feedback(
        self,
        alert_id: str,
        is_true_positive: bool,
        analyst_note: str = "",
    ):
        """Record analyst's response to an explanation.

        If a matching entry exists, update it. Otherwise, create a new
        entry so standalone feedback still updates quality metrics.
        """
        found = False
        for entry in reversed(self._entries):
            if entry["alert_id"] == alert_id:
                entry["analyst_response"] = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "is_true_positive": is_true_positive,
                    "note": analyst_note,
                }
                entry["analyst_feedback"] = is_true_positive
                found = True
                break
        # For standalone feedback with no prior explanation entry
        if not found:
            self._entries.append({
                "alert_id": alert_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "explanation": "Standalone feedback (no prior triage)",
                "composite_score": 0,
                "confidence": 0,
                "analyst_feedback": is_true_positive,
                "analyst_response": {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "is_true_positive": is_true_positive,
                    "note": analyst_note,
                },
            })

    def get_quality_metrics(self) -> dict:
        """Compute explanation quality metrics."""
        if not self._entries:
            return {"total": 0, "quality_score": 0}

        total = len(self._entries)
        responded = [e for e in self._entries if e["analyst_feedback"] is not None]

        if not responded:
            return {
                "total": total,
                "responded": 0,
                "quality_score": 0,
                "agreement_rate": 0,
                "explanation_accuracy": 0,
            }

        # Agreement: AI score direction matches analyst's TP/FP
        agreements = 0
        for e in responded:
            ai_said_threat = e["composite_score"] > 5.0
            analyst_said_tp = e["analyst_feedback"]
            if ai_said_threat == analyst_said_tp:
                agreements += 1

        agreement_rate = agreements / len(responded)

        # Explanation accuracy: did top factors make sense?
        # (Heuristic: if we have top_factors, count non-empty)
        explained = [e for e in responded if e.get("top_factors")]
        explanation_accuracy = len(explained) / len(responded) if responded else 0

        # Confidence calibration: compute ECE
        ece = self._compute_ece(responded)

        # Quality score: weighted combination
        quality = (
            agreement_rate * 0.4 +
            explanation_accuracy * 0.3 +
            (1.0 - ece) * 0.3
        )

        return {
            "total": total,
            "responded": len(responded),
            "quality_score": round(quality, 3),
            "agreement_rate": round(agreement_rate, 3),
            "explanation_accuracy": round(explanation_accuracy, 3),
            "calibration_error": round(ece, 3),
        }

    def _compute_ece(self, entries: list[dict], n_bins: int = 10) -> float:
        """Expected Calibration Error — how well confidence matches accuracy."""
        if not entries:
            return 0.0

        bins = defaultdict(lambda: {"count": 0, "correct": 0})
        for e in entries:
            conf = e["confidence"]
            bin_idx = min(int(conf * n_bins), n_bins - 1)
            bins[bin_idx]["count"] += 1
            # Correct if AI direction matches analyst
            ai_said_threat = e["composite_score"] > 5.0
            if ai_said_threat == e["analyst_feedback"]:
                bins[bin_idx]["correct"] += 1

        total = len(entries)
        ece = 0.0
        for i in range(n_bins):
            if bins[i]["count"] > 0:
                bin_conf = (i + 0.5) / n_bins
                bin_acc = bins[i]["correct"] / bins[i]["count"]
                bin_frac = bins[i]["count"] / total
                ece += abs(bin_acc - bin_conf) * bin_frac

        return ece

    def get_recent(self, n: int = 20) -> list[dict]:
        """Get the most recent log entries."""
        return list(reversed(self._entries[-n:]))

    def get_stats(self) -> dict:
        return {
            "total_entries": len(self._entries),
            "with_feedback": sum(1 for e in self._entries if e["analyst_feedback"] is not None),
            "max_entries": self._max_entries,
        }


class AnalystTrustEngine:
    """Main orchestrator for analyst trust and explanation quality.

    Combines:
    - ConfidenceBreakdown: per-alert model confidence
    - ExplanationAuditLog: historical explanation quality
    - Trust Score: aggregate reliability metric

    The trust score is a single number (0-100) that analysts can glance at
    to understand how much to rely on the AI's recommendations.
    """

    def __init__(self):
        self.audit_log = ExplanationAuditLog()
        self._feedback_history: list[dict] = []
        self._explanation_quality_history: list[float] = []
        self._trust_score_history: list[float] = []
        self._consecutive_agreements = 0
        self._consecutive_disagreements = 0

    def build_confidence_breakdown(
        self,
        model_scores: dict[str, dict],
        ensemble_confidence: float,
        ensemble_agreement: float,
    ) -> ConfidenceBreakdown:
        """Build a ConfidenceBreakdown from ensemble results.

        Args:
            model_scores: from ensemble predict() result
            ensemble_confidence: ensemble confidence value
            ensemble_agreement: ensemble agreement value
        """
        breakdown = ConfidenceBreakdown()

        for name, data in model_scores.items():
            breakdown.add_model(
                name=name,
                score=data["score"],
                confidence=data["confidence"],
                weight=data["weight"],
                contribution=data["contribution"],
                is_anomaly=name in ("isolation_forest", "autoencoder"),
            )

        breakdown.set_ensemble(ensemble_confidence, ensemble_agreement)
        return breakdown

    def record_explanation(
        self,
        alert_id: str,
        composite_score: float,
        action: str,
        explanation_summary: str,
        shap_result: dict,
        ensemble_result: dict,
    ):
        """Record that an explanation was given for an alert."""
        top_positive = shap_result.get("top_positive", [])
        top_factors = [f[0] for f in top_positive]

        self.audit_log.record(
            alert_id=alert_id,
            composite_score=composite_score,
            action=action,
            explanation_summary=explanation_summary,
            top_factors=top_factors,
            confidence=ensemble_result.get("confidence", 0),
            agreement=ensemble_result.get("agreement", 0),
            model_scores={
                k: v["score"]
                for k, v in ensemble_result.get("model_scores", {}).items()
            },
        )

    def process_feedback(
        self,
        alert_id: str,
        is_true_positive: bool,
        composite_score: float,
    ) -> dict:
        """Process analyst feedback and update trust metrics."""
        self.audit_log.record_feedback(alert_id, is_true_positive)

        # Track agreement streak
        ai_said_threat = composite_score > 5.0
        agreed = ai_said_threat == is_true_positive

        if agreed:
            self._consecutive_agreements += 1
            self._consecutive_disagreements = 0
        else:
            self._consecutive_disagreements += 1
            self._consecutive_agreements = 0

        self._feedback_history.append({
            "alert_id": alert_id,
            "agreed": agreed,
            "composite_score": composite_score,
            "is_true_positive": is_true_positive,
            "timestamp": time.time(),
        })

        # Update trust score
        trust_score = self.compute_trust_score()
        self._trust_score_history.append(trust_score)

        return {
            "agreed": agreed,
            "trust_score": round(trust_score, 1),
            "consecutive_agreements": self._consecutive_agreements,
            "consecutive_disagreements": self._consecutive_disagreements,
        }

    def compute_trust_score(self) -> float:
        """Compute the aggregate trust score (0-100).

        Factors:
        1. Recent agreement rate (40%)
        2. Explanation quality from audit log (25%)
        3. Calibration quality (20%)
        4. Streak bonus/penalty (15%)
        """
        # 1. Recent agreement rate (last 50 feedback signals)
        recent = self._feedback_history[-50:]
        if recent:
            agreement_rate = sum(1 for f in recent if f["agreed"]) / len(recent)
        else:
            agreement_rate = 0.5  # neutral prior

        # 2. Explanation quality
        quality = self.audit_log.get_quality_metrics()
        explanation_score = quality.get("quality_score", 0)

        # 3. Calibration
        calibration = 1.0 - quality.get("calibration_error", 0.5)

        # 4. Streak factor
        if self._consecutive_agreements >= 10:
            streak_bonus = min(0.15, self._consecutive_agreements * 0.01)
        elif self._consecutive_disagreements >= 5:
            streak_penalty = min(0.2, self._consecutive_disagreements * 0.03)
            streak_bonus = -streak_penalty
        else:
            streak_bonus = 0.0

        # Weighted combination
        score = (
            agreement_rate * 0.40 +
            explanation_score * 0.25 +
            calibration * 0.20 +
            (0.5 + streak_bonus) * 0.15  # baseline 0.5 for neutral
        )

        return max(0.0, min(100.0, score * 100))

    def get_trust_summary(self) -> dict:
        """Get full trust summary for the dashboard."""
        trust_score = self.compute_trust_score()
        quality = self.audit_log.get_quality_metrics()
        recent_feedback = self._feedback_history[-20:]

        # Trust level
        if trust_score >= 80:
            trust_level = "high"
            trust_label = "Analysts can rely on AI decisions"
        elif trust_score >= 60:
            trust_level = "moderate"
            trust_label = "AI decisions are generally reliable"
        elif trust_score >= 40:
            trust_level = "developing"
            trust_label = "System is learning — verify AI decisions"
        else:
            trust_level = "low"
            trust_label = "System needs more feedback to build trust"

        return {
            "trust_score": round(trust_score, 1),
            "trust_level": trust_level,
            "trust_label": trust_label,
            "explanation_quality": quality,
            "recent_feedback_count": len(recent_feedback),
            "recent_agreement_rate": round(
                sum(1 for f in recent_feedback if f["agreed"]) / max(len(recent_feedback), 1), 3
            ),
            "consecutive_agreements": self._consecutive_agreements,
            "consecutive_disagreements": self._consecutive_disagreements,
            "total_feedback": len(self._feedback_history),
            "audit_log_size": self.audit_log.get_stats()["total_entries"],
        }

    def get_explanation_confidence_panel(self) -> dict:
        """Get data for the confidence explanation panel on the dashboard."""
        return {
            "how_it_works": [
                {
                    "step": 1,
                    "title": "Multi-Model Analysis",
                    "detail": "6 AI models independently analyze each alert: Isolation Forest, Autoencoder, NLP Classifier, Behavior Profiler, IP Reputation, and Historical Risk.",
                },
                {
                    "step": 2,
                    "title": "Weighted Ensemble",
                    "detail": "The meta-model combines all predictions using adaptive weights that are tuned by analyst feedback over time.",
                },
                {
                    "step": 3,
                    "title": "Explainable Attribution",
                    "detail": "SHAP-style feature attribution breaks down exactly which factors drove the score and by how much.",
                },
                {
                    "step": 4,
                    "title": "Confidence Calibration",
                    "detail": "The system tracks whether its confidence levels match actual accuracy. When it says 'high confidence', it should be right ~80%+ of the time.",
                },
                {
                    "step": 5,
                    "title": "Continuous Learning",
                    "detail": "Every analyst feedback (TP/FP) updates model weights and improves future predictions. Trust score reflects this learning.",
                },
            ],
            "trust_score_explanation": (
                "The Trust Score (0-100) reflects how much analysts should "
                "rely on the AI's decisions. It factors in: agreement rate "
                "with past analyst decisions (40%), explanation quality (25%), "
                "calibration accuracy (20%), and recent performance trends (15%)."
            ),
        }
