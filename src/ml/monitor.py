"""Model Performance Monitor — tracks accuracy, precision, recall, F1, and drift.

Maintains time-series data for every model in the ensemble so the dashboard
can render live performance charts.  Also detects statistical drift using
a sliding-window Kolmogorov-Smirnov-like test on score distributions.
"""

from __future__ import annotations

import math
import time
import threading
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


#  Data Classes 

@dataclass
class PredictionRecord:
    """A single prediction with its ground truth (filled in later via feedback)."""
    timestamp: float
    model_name: str
    predicted_score: float      # 0-1
    predicted_class: str        # "threat" or "normal"
    actual_class: Optional[str] = None  # filled by feedback
    alert_id: Optional[str] = None


@dataclass
class ModelMetrics:
    """Snapshot of a model's performance metrics."""
    model_name: str
    accuracy: float = 0.0
    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0
    total_predictions: int = 0
    true_positives: int = 0
    false_positives: int = 0
    true_negatives: int = 0
    false_negatives: int = 0
    avg_predicted_score: float = 0.0
    score_std: float = 0.0
    drift_score: float = 0.0    # 0 = no drift, 1 = significant drift
    drift_status: str = "stable"  # stable, warning, critical
    last_updated: float = 0.0

    def to_dict(self) -> dict:
        return {
            "model_name": self.model_name,
            "accuracy": round(self.accuracy, 4),
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1_score": round(self.f1_score, 4),
            "total_predictions": self.total_predictions,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "true_negatives": self.true_negatives,
            "false_negatives": self.false_negatives,
            "avg_predicted_score": round(self.avg_predicted_score, 4),
            "score_std": round(self.score_std, 4),
            "drift_score": round(self.drift_score, 4),
            "drift_status": self.drift_status,
            "last_updated": self.last_updated,
        }


@dataclass
class TimeSeriesPoint:
    """A single point in a time series for charting."""
    timestamp: float
    value: float
    label: str = ""

    def to_dict(self):
        return {"t": round(self.timestamp, 1), "v": round(self.value, 4), "l": self.label}


#  Main Monitor 

class ModelPerformanceMonitor:
    """Track and visualize model performance metrics in real-time.

    Features:
    - Per-model confusion matrix (TP, FP, TN, FN)
    - Rolling accuracy, precision, recall, F1
    - Time-series storage for dashboard charts
    - Statistical drift detection on score distributions
    - Ensemble-level aggregate metrics
    """

    # Drift detection thresholds
    DRIFT_WARNING = 0.15
    DRIFT_CRITICAL = 0.30

    # How many predictions to keep in the sliding window for drift
    DRIFT_WINDOW = 200

    # How many time-series points to keep (1 per minute = ~24h)
    MAX_TIME_SERIES = 1440

    # Models to track
    MODEL_NAMES = [
        "isolation_forest",
        "autoencoder",
        "nlp_classifier",
        "behavior_profiler",
        "ip_reputation",
        "historical_risk",
        "ensemble",
    ]

    def __init__(self):
        self._lock = threading.RLock()  # Reentrant to avoid deadlock in update_all/get_metrics

        # Per-model prediction history (sliding window for drift)
        self._predictions: dict[str, deque] = {
            name: deque(maxlen=self.DRIFT_WINDOW) for name in self.MODEL_NAMES
        }

        # Per-model feedback-confirmed records (for confusion matrix)
        self._confirmed: dict[str, deque] = {
            name: deque(maxlen=self.DRIFT_WINDOW * 2) for name in self.MODEL_NAMES
        }

        # Per-model current metrics
        self._metrics: dict[str, ModelMetrics] = {
            name: ModelMetrics(model_name=name) for name in self.MODEL_NAMES
        }

        # Time-series data for charts
        self._time_series: dict[str, list[TimeSeriesPoint]] = defaultdict(list)

        # Ensemble-level aggregates over time
        self._ensemble_history: deque = deque(maxlen=500)

        # Global counters
        self._total_predictions = 0
        self._total_confirmed = 0

        # Baseline distributions for drift detection (set after initial training)
        self._baseline_means: dict[str, float] = {}
        self._baseline_stds: dict[str, float] = {}

    #  Record Predictions 

    def record_prediction(
        self,
        model_name: str,
        score: float,
        predicted_class: str,
        alert_id: Optional[str] = None,
    ):
        """Record a model's prediction for later comparison with ground truth."""
        record = PredictionRecord(
            timestamp=time.time(),
            model_name=model_name,
            predicted_score=score,
            predicted_class=predicted_class,
            alert_id=alert_id,
        )
        with self._lock:
            if model_name in self._predictions:
                self._predictions[model_name].append(record)
            self._total_predictions += 1

    def record_ensemble_prediction(
        self,
        composite_score: float,
        model_scores: dict[str, float],
        predicted_class: str,
        alert_id: Optional[str] = None,
    ):
        """Record an ensemble prediction and all sub-model scores."""
        # Record ensemble
        self.record_prediction("ensemble", composite_score / 10.0, predicted_class, alert_id)

        # Record each sub-model
        for name, score in model_scores.items():
            if name in self._predictions:
                self.record_prediction(name, score, predicted_class, alert_id)

    #  Record Feedback (Ground Truth) 

    def record_feedback(
        self,
        alert_id: str,
        is_true_positive: bool,
    ):
        """Match feedback to predictions and update confusion matrices."""
        actual_class = "threat" if is_true_positive else "normal"

        with self._lock:
            for model_name in self.MODEL_NAMES:
                confirmed = 0
                for pred in self._predictions[model_name]:
                    if pred.alert_id == alert_id and pred.actual_class is None:
                        pred.actual_class = actual_class
                        self._confirmed[model_name].append(pred)
                        confirmed += 1

                if confirmed > 0:
                    self._total_confirmed += confirmed

            # Also record ensemble feedback
            for pred in self._predictions.get("ensemble", []):
                if pred.alert_id == alert_id and pred.actual_class is None:
                    pred.actual_class = actual_class
                    self._confirmed["ensemble"].append(pred)

    #  Compute Metrics 

    def _compute_metrics(self, model_name: str) -> ModelMetrics:
        """Recompute metrics for a single model from its confirmed records."""
        records = list(self._confirmed[model_name])
        m = self._metrics[model_name]

        if not records:
            m.total_predictions = len(self._predictions.get(model_name, []))
            return m

        tp = sum(1 for r in records if r.predicted_class == "threat" and r.actual_class == "threat")
        fp = sum(1 for r in records if r.predicted_class == "threat" and r.actual_class == "normal")
        tn = sum(1 for r in records if r.predicted_class == "normal" and r.actual_class == "normal")
        fn = sum(1 for r in records if r.predicted_class == "normal" and r.actual_class == "threat")

        total = tp + fp + tn + fn
        m.true_positives = tp
        m.false_positives = fp
        m.true_negatives = tn
        m.false_negatives = fn
        m.total_predictions = total

        # Accuracy
        m.accuracy = (tp + tn) / total if total > 0 else 0.0

        # Precision (of threat predictions)
        m.precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0

        # Recall (of actual threats)
        m.recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0

        # F1
        if m.precision + m.recall > 0:
            m.f1_score = 2 * (m.precision * m.recall) / (m.precision + m.recall)
        else:
            m.f1_score = 0.0

        # Score statistics
        scores = [r.predicted_score for r in records]
        m.avg_predicted_score = sum(scores) / len(scores)
        mean = m.avg_predicted_score
        m.score_std = (
            math.sqrt(sum((s - mean) ** 2 for s in scores) / len(scores))
            if len(scores) > 1 else 0.0
        )

        m.last_updated = time.time()
        return m

    def _compute_drift(self, model_name: str) -> float:
        """Detect score distribution drift using population stability."""
        preds = list(self._predictions.get(model_name, []))
        if len(preds) < 30:
            return 0.0

        # Compare recent window vs earlier window
        mid = len(preds) // 2
        early = [p.predicted_score for p in preds[:mid]]
        recent = [p.predicted_score for p in preds[mid:]]

        if not early or not recent:
            return 0.0

        # Simple drift: difference in means normalized by std
        mean_early = sum(early) / len(early)
        mean_recent = sum(recent) / len(recent)
        std_early = math.sqrt(sum((s - mean_early) ** 2 for s in early) / len(early)) or 0.1

        drift = abs(mean_recent - mean_early) / std_early
        return min(1.0, drift)

    #  Time Series Recording 

    def _record_time_series(self, model_name: str, metrics: ModelMetrics):
        """Store metric values as time-series points for charting."""
        now = time.time()
        key = model_name

        self._time_series[f"{key}_accuracy"].append(
            TimeSeriesPoint(now, metrics.accuracy, "accuracy")
        )
        self._time_series[f"{key}_precision"].append(
            TimeSeriesPoint(now, metrics.precision, "precision")
        )
        self._time_series[f"{key}_recall"].append(
            TimeSeriesPoint(now, metrics.recall, "recall")
        )
        self._time_series[f"{key}_f1"].append(
            TimeSeriesPoint(now, metrics.f1_score, "f1")
        )
        self._time_series[f"{key}_drift"].append(
            TimeSeriesPoint(now, metrics.drift_score, "drift")
        )

        # Trim old points
        for k in list(self._time_series.keys()):
            if len(self._time_series[k]) > self.MAX_TIME_SERIES:
                self._time_series[k] = self._time_series[k][-self.MAX_TIME_SERIES:]

    #  Public API 

    def update_all(self) -> dict[str, ModelMetrics]:
        """Recompute all model metrics. Call periodically or after feedback."""
        with self._lock:
            results = {}
            for name in self.MODEL_NAMES:
                m = self._compute_metrics(name)
                drift = self._compute_drift(name)
                m.drift_score = drift

                if drift >= self.DRIFT_CRITICAL:
                    m.drift_status = "critical"
                elif drift >= self.DRIFT_WARNING:
                    m.drift_status = "warning"
                else:
                    m.drift_status = "stable"

                self._record_time_series(name, m)
                results[name] = m

            return results

    def get_metrics(self) -> dict:
        """Get current metrics for all models."""
        with self._lock:
            self.update_all()
            return {
                name: m.to_dict()
                for name, m in self._metrics.items()
            }

    def get_model_metrics(self, model_name: str) -> dict:
        """Get metrics for a single model."""
        with self._lock:
            self._compute_metrics(model_name)
            m = self._metrics.get(model_name)
            if m:
                return m.to_dict()
            return {"error": f"Unknown model: {model_name}"}

    def get_ensemble_summary(self) -> dict:
        """Get aggregate ensemble performance summary."""
        with self._lock:
            self.update_all()
            ensemble = self._metrics["ensemble"]

            # Overall stats
            all_models = [self._metrics[n] for n in self.MODEL_NAMES if n != "ensemble"]
            avg_accuracy = sum(m.accuracy for m in all_models) / max(len(all_models), 1)
            avg_f1 = sum(m.f1_score for m in all_models) / max(len(all_models), 1)

            # Best/worst model
            best = max(all_models, key=lambda m: m.f1_score) if all_models else None
            worst = min(all_models, key=lambda m: m.f1_score) if all_models else None

            return {
                "ensemble_accuracy": ensemble.accuracy,
                "ensemble_precision": ensemble.precision,
                "ensemble_recall": ensemble.recall,
                "ensemble_f1": ensemble.f1_score,
                "ensemble_drift": ensemble.drift_score,
                "ensemble_drift_status": ensemble.drift_status,
                "avg_model_accuracy": avg_accuracy,
                "avg_model_f1": avg_f1,
                "best_model": best.model_name if best else None,
                "best_model_f1": best.f1_score if best else 0,
                "worst_model": worst.model_name if worst else None,
                "worst_model_f1": worst.f1_score if worst else 0,
                "total_predictions": self._total_predictions,
                "total_confirmed": self._total_confirmed,
                "confirmation_rate": (
                    self._total_confirmed / max(self._total_predictions, 1)
                ),
                "models_tracked": len(self.MODEL_NAMES),
            }

    def get_time_series(
        self,
        model_name: str = "ensemble",
        metric: str = "accuracy",
        limit: int = 200,
    ) -> list[dict]:
        """Get time-series data for charting."""
        key = f"{model_name}_{metric}"
        with self._lock:
            series = self._time_series.get(key, [])
            return [p.to_dict() for p in series[-limit:]]

    def get_all_time_series(self, model_name: str = "ensemble") -> dict:
        """Get all metric time series for a model (for dashboard charts)."""
        result = {}
        for metric in ["accuracy", "precision", "recall", "f1", "drift"]:
            result[metric] = self.get_time_series(model_name, metric)
        return result

    def get_drift_alerts(self) -> list[dict]:
        """Get all models currently showing drift."""
        with self._lock:
            self.update_all()
            alerts = []
            for name, m in self._metrics.items():
                if m.drift_status != "stable":
                    alerts.append({
                        "model": name,
                        "drift_score": round(m.drift_score, 4),
                        "status": m.drift_status,
                        "message": (
                            f"{name} showing {'critical' if m.drift_status == 'critical' else 'moderate'} "
                            f"score distribution drift ({m.drift_score:.2f}). "
                            f"Consider retraining."
                        ),
                        "timestamp": m.last_updated,
                    })
            return sorted(alerts, key=lambda a: a["drift_score"], reverse=True)

    def get_confusion_matrix(self, model_name: str = "ensemble") -> dict:
        """Get the confusion matrix for a model."""
        with self._lock:
            m = self._metrics.get(model_name)
            if not m:
                return {"error": "Unknown model"}
            return {
                "model_name": model_name,
                "true_positives": m.true_positives,
                "false_positives": m.false_positives,
                "true_negatives": m.true_negatives,
                "false_negatives": m.false_negatives,
                "total": m.total_predictions,
                "accuracy": round(m.accuracy, 4),
                "precision": round(m.precision, 4),
                "recall": round(m.recall, 4),
                "f1_score": round(m.f1_score, 4),
            }

    def reset(self):
        """Reset all metrics (for retraining)."""
        with self._lock:
            for name in self.MODEL_NAMES:
                self._predictions[name].clear()
                self._confirmed[name].clear()
                self._metrics[name] = ModelMetrics(model_name=name)
            self._time_series.clear()
            self._total_predictions = 0
            self._total_confirmed = 0


#  Singleton 

model_monitor = ModelPerformanceMonitor()
