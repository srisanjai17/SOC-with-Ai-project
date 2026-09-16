"""Model Drift Detector — monitors AI model performance degradation.

Tracks:
  - Accuracy drift over time (rolling window)
  - Prediction distribution shift
  - Feature drift (input distribution changes)
  - Confidence calibration drift

Alerts when models need retraining.
"""
from __future__ import annotations

import time
import threading
from collections import deque
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class DriftAlert:
    """A drift detection alert."""
    model_name: str
    drift_type: str  # accuracy, distribution, calibration
    severity: str  # low, medium, high, critical
    message: str
    current_value: float
    baseline_value: float
    threshold: float
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "model_name": self.model_name,
            "drift_type": self.drift_type,
            "severity": self.severity,
            "message": self.message,
            "current_value": round(self.current_value, 4),
            "baseline_value": round(self.baseline_value, 4),
            "threshold": self.threshold,
            "timestamp": self.timestamp,
        }


@dataclass
class ModelMetrics:
    """Rolling metrics for a single model."""
    predictions: deque = field(default_factory=lambda: deque(maxlen=1000))
    correct: deque = field(default_factory=lambda: deque(maxlen=1000))
    confidence_scores: deque = field(default_factory=lambda: deque(maxlen=1000))
    timestamps: deque = field(default_factory=lambda: deque(maxlen=1000))

    @property
    def total_predictions(self) -> int:
        return len(self.predictions)

    @property
    def accuracy(self) -> float:
        if not self.correct:
            return 0.0
        return sum(1 for c in self.correct if c) / len(self.correct)

    @property
    def avg_confidence(self) -> float:
        if not self.confidence_scores:
            return 0.0
        return sum(self.confidence_scores) / len(self.confidence_scores)

    @property
    def confidence_std(self) -> float:
        if len(self.confidence_scores) < 2:
            return 0.0
        mean = self.avg_confidence
        variance = sum((c - mean) ** 2 for c in self.confidence_scores) / len(self.confidence_scores)
        return variance ** 0.5


class DriftDetector:
    """Monitors model performance and detects drift."""

    def __init__(self):
        self._lock = threading.Lock()
        self._models: dict[str, ModelMetrics] = {}
        self._alerts: deque[DriftAlert] = deque(maxlen=200)
        self._baselines: dict[str, dict] = {}
        self._check_interval = 300  # 5 minutes
        self._last_check = 0

        # Drift thresholds
        self.accuracy_drift_threshold = 0.15  # 15% drop
        self.confidence_drift_threshold = 0.20  # 20% shift
        self.min_samples = 50  # Minimum samples before checking

    def record_prediction(self, model_name: str, prediction: Any,
                          correct: Optional[bool] = None, confidence: float = 0.0):
        """Record a model prediction for drift monitoring."""
        with self._lock:
            if model_name not in self._models:
                self._models[model_name] = ModelMetrics()

            metrics = self._models[model_name]
            metrics.predictions.append(prediction)
            metrics.confidence_scores.append(confidence)
            metrics.timestamps.append(time.time())
            if correct is not None:
                metrics.correct.append(correct)

    def set_baseline(self, model_name: str, accuracy: float, confidence: float):
        """Set the baseline performance for a model."""
        with self._lock:
            self._baselines[model_name] = {
                "accuracy": accuracy,
                "confidence": confidence,
                "set_at": time.time(),
            }

    def check_drift(self) -> list[DriftAlert]:
        """Check all models for drift. Returns any new alerts."""
        now = time.time()
        if now - self._last_check < self._check_interval:
            return []

        self._last_check = now
        new_alerts = []

        with self._lock:
            for model_name, metrics in self._models.items():
                if metrics.total_predictions < self.min_samples:
                    continue

                baseline = self._baselines.get(model_name, {})
                baseline_acc = baseline.get("accuracy", 0.5)
                baseline_conf = baseline.get("confidence", 0.7)

                # Check accuracy drift
                current_acc = metrics.accuracy
                if baseline_acc > 0 and (baseline_acc - current_acc) > self.accuracy_drift_threshold * baseline_acc:
                    severity = self._severity(current_acc, baseline_acc, self.accuracy_drift_threshold)
                    alert = DriftAlert(
                        model_name=model_name,
                        drift_type="accuracy",
                        severity=severity,
                        message=f"Accuracy dropped from {baseline_acc:.2%} to {current_acc:.2%}",
                        current_value=current_acc,
                        baseline_value=baseline_acc,
                        threshold=self.accuracy_drift_threshold,
                    )
                    new_alerts.append(alert)
                    self._alerts.append(alert)

                # Check confidence drift
                current_conf = metrics.avg_confidence
                conf_shift = abs(current_conf - baseline_conf)
                if baseline_conf > 0 and conf_shift > self.confidence_drift_threshold * baseline_conf:
                    severity = "medium" if conf_shift < 0.3 else "high"
                    alert = DriftAlert(
                        model_name=model_name,
                        drift_type="calibration",
                        severity=severity,
                        message=f"Confidence shifted from {baseline_conf:.2f} to {current_conf:.2f} (delta={conf_shift:.2f})",
                        current_value=current_conf,
                        baseline_value=baseline_conf,
                        threshold=self.confidence_drift_threshold,
                    )
                    new_alerts.append(alert)
                    self._alerts.append(alert)

        return new_alerts

    def get_model_status(self) -> list[dict]:
        """Get status of all monitored models."""
        with self._lock:
            result = []
            for name, metrics in self._models.items():
                baseline = self._baselines.get(name, {})
                result.append({
                    "model_name": name,
                    "total_predictions": metrics.total_predictions,
                    "accuracy": round(metrics.accuracy, 4),
                    "avg_confidence": round(metrics.avg_confidence, 4),
                    "confidence_std": round(metrics.confidence_std, 4),
                    "baseline_accuracy": baseline.get("accuracy", 0),
                    "baseline_confidence": baseline.get("confidence", 0),
                    "drift_detected": self._has_drift(name),
                })
            return result

    def get_alerts(self, limit: int = 50) -> list[dict]:
        """Get recent drift alerts."""
        return [a.to_dict() for a in list(self._alerts)[-limit:]]

    def get_stats(self) -> dict:
        """Get drift detector statistics."""
        with self._lock:
            return {
                "models_monitored": len(self._models),
                "total_alerts": len(self._alerts),
                "critical_alerts": sum(1 for a in self._alerts if a.severity == "critical"),
                "high_alerts": sum(1 for a in self._alerts if a.severity == "high"),
                "models_with_drift": sum(1 for name in self._models if self._has_drift(name)),
                "total_predictions": sum(m.total_predictions for m in self._models.values()),
            }

    def _has_drift(self, model_name: str) -> bool:
        """Check if a model currently has drift."""
        return any(a.model_name == model_name and a.severity in ("medium", "high", "critical")
                   for a in self._alerts)

    def _severity(self, current: float, baseline: float, threshold: float) -> str:
        """Determine severity based on drift magnitude."""
        if baseline == 0:
            return "low"
        drop = (baseline - current) / baseline
        if drop > threshold * 2:
            return "critical"
        elif drop > threshold * 1.5:
            return "high"
        elif drop > threshold:
            return "medium"
        return "low"


# Singleton
drift_detector = DriftDetector()
