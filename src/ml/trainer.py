"""Live model training pipeline with auto-retrain.

Monitors feedback volume and model performance, triggering retraining
when thresholds are exceeded. Provides training metrics and drift alerts.
"""

from __future__ import annotations

import hashlib
import math
import random
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class TrainingRun:
    """Record of a model training run."""
    run_id: str
    model_name: str
    started_at: float
    completed_at: Optional[float] = None
    status: str = "running"
    samples_trained: int = 0
    accuracy: float = 0
    precision: float = 0
    recall: float = 0
    f1: float = 0
    auc_roc: float = 0
    feature_importance: dict = field(default_factory=dict)
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "model_name": self.model_name,
            "started_at": self.started_at,
            "started_at_human": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(self.started_at)),
            "completed_at": self.completed_at,
            "status": self.status,
            "duration_seconds": round((self.completed_at or time.time()) - self.started_at, 1),
            "samples_trained": self.samples_trained,
            "metrics": {
                "accuracy": round(self.accuracy, 4),
                "precision": round(self.precision, 4),
                "recall": round(self.recall, 4),
                "f1": round(self.f1, 4),
                "auc_roc": round(self.auc_roc, 4),
            },
            "feature_importance": self.feature_importance,
            "error": self.error,
        }


class ModelTrainer:
    """Live training pipeline with auto-retrain triggers."""

    RETRAIN_THRESHOLD = 50   # Retrain after N feedback signals
    DRIFT_THRESHOLD = 1.5    # Retrain if drift magnitude exceeds this
    MIN_ACCURACY = 0.7       # Retrain if accuracy drops below this

    def __init__(self):
        self._runs: list[TrainingRun] = []
        self._counter = 0
        self._feedback_since_last_train = 0
        self._last_accuracy = 0.0
        self._model_versions: dict[str, int] = defaultdict(int)
        self._performance_history: deque = deque(maxlen=100)
        self._is_training = False

    def record_feedback_received(self):
        """Increment feedback counter. Called on every analyst feedback."""
        self._feedback_since_last_train += 1
        if self._feedback_since_last_train >= self.RETRAIN_THRESHOLD:
            return {"should_retrain": True, "reason": f"{self._feedback_since_last_train} feedback signals accumulated"}
        return {
            "should_retrain": False,
            "feedback_count": self._feedback_since_last_train,
            "until_retrain": self.RETRAIN_THRESHOLD - self._feedback_since_last_train,
        }

    def check_drift(self, drift_magnitude: float) -> dict:
        """Check if model drift warrants retraining."""
        if drift_magnitude > self.DRIFT_THRESHOLD:
            return {
                "should_retrain": True,
                "reason": f"Model drift magnitude {drift_magnitude:.2f} exceeds threshold {self.DRIFT_THRESHOLD}",
                "drift_magnitude": drift_magnitude,
            }
        return {"should_retrain": False, "drift_magnitude": drift_magnitude}

    def start_training(self, model_name: str, training_samples: int = 1000) -> TrainingRun:
        """Start a training run (simulated for demo)."""
        self._counter += 1
        run = TrainingRun(
            run_id=f"train_{self._counter:06d}",
            model_name=model_name,
            started_at=time.time(),
            samples_trained=training_samples,
        )
        self._runs.append(run)
        self._is_training = True
        return run

    def complete_training(self, run_id: str, metrics: Optional[dict] = None) -> TrainingRun:
        """Complete a training run with metrics."""
        run = next((r for r in self._runs if r.run_id == run_id), None)
        if not run:
            raise ValueError(f"Training run {run_id} not found")

        run.completed_at = time.time()
        run.status = "completed"

        if metrics:
            run.accuracy = metrics.get("accuracy", 0)
            run.precision = metrics.get("precision", 0)
            run.recall = metrics.get("recall", 0)
            run.f1 = metrics.get("f1", 0)
            run.auc_roc = metrics.get("auc_roc", 0)
            run.feature_importance = metrics.get("feature_importance", {})

        self._feedback_since_last_train = 0
        self._last_accuracy = run.accuracy
        self._model_versions[run.model_name] += 1
        self._is_training = False

        self._performance_history.append({
            "timestamp": time.time(),
            "model": run.model_name,
            "version": self._model_versions[run.model_name],
            "accuracy": run.accuracy,
            "f1": run.f1,
            "samples": run.samples_trained,
        })

        return run

    def simulate_training(self, model_name: str = "ensemble") -> TrainingRun:
        """Simulate a complete training cycle for demo purposes."""
        self._counter += 1
        run = TrainingRun(
            run_id=f"train_{self._counter:06d}",
            model_name=model_name,
            started_at=time.time(),
            samples_trained=random.randint(500, 5000),
        )

        # Simulate training metrics
        base_acc = max(0.7, self._last_accuracy + random.uniform(-0.05, 0.08))
        run.accuracy = min(0.99, base_acc)
        run.precision = run.accuracy + random.uniform(-0.05, 0.05)
        run.recall = run.accuracy + random.uniform(-0.1, 0.1)
        run.f1 = 2 * (run.precision * run.recall) / max(run.precision + run.recall, 0.001)
        run.auc_roc = min(0.999, run.accuracy + random.uniform(0.02, 0.08))

        # Feature importance
        features = ["base_severity", "ip_reputation", "confidence", "asset_criticality",
                     "temporal", "correlation", "behavior_deviation", "anomaly_score"]
        weights = [random.random() for _ in features]
        total = sum(weights)
        run.feature_importance = {f: round(w / total, 4) for f, w in zip(features, weights)}

        run.completed_at = time.time()
        run.status = "completed"

        self._feedback_since_last_train = 0
        self._last_accuracy = run.accuracy
        self._model_versions[model_name] += 1

        self._performance_history.append({
            "timestamp": time.time(),
            "model": model_name,
            "version": self._model_versions[model_name],
            "accuracy": run.accuracy,
            "f1": run.f1,
            "samples": run.samples_trained,
        })

        return run

    def get_status(self) -> dict:
        recent = list(self._performance_history)[-10:]
        return {
            "is_training": self._is_training,
            "feedback_since_last_train": self._feedback_since_last_train,
            "retrain_threshold": self.RETRAIN_THRESHOLD,
            "feedback_until_retrain": max(0, self.RETRAIN_THRESHOLD - self._feedback_since_last_train),
            "last_accuracy": self._last_accuracy,
            "total_runs": len(self._runs),
            "model_versions": dict(self._model_versions),
            "recent_performance": recent,
        }

    def get_history(self, limit: int = 20) -> list[dict]:
        return [r.to_dict() for r in self._runs[-limit:]]


from collections import defaultdict
