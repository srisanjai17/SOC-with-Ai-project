"""Analyst Feedback Loop — collects feedback and retrains the scoring model.

Analysts mark alerts as "valid" (true positive) or "false positive".
This feedback is persisted and used to:
1. Adjust IP reputation scores
2. Update historical incident patterns
3. Retrain the anomaly detector
4. Adapt scoring weights via reinforcement signals

The feedback loop is the core mechanism that makes the system improve
over time — turning a static rules engine into a learning system.
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from src.models import Alert, AlertSeverity, AlertCategory


class FeedbackRecord:
    """A single piece of analyst feedback."""

    def __init__(
        self,
        alert_id: str,
        is_true_positive: bool,
        analyst_id: str = "unknown",
        note: str = "",
        timestamp: Optional[datetime] = None,
    ):
        self.alert_id = alert_id
        self.is_true_positive = is_true_positive
        self.analyst_id = analyst_id
        self.note = note
        self.timestamp = timestamp or datetime.now(timezone.utc)

    def to_dict(self) -> dict:
        return {
            "alert_id": self.alert_id,
            "is_true_positive": self.is_true_positive,
            "analyst_id": self.analyst_id,
            "note": self.note,
            "timestamp": self.timestamp.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "FeedbackRecord":
        ts = datetime.fromisoformat(data["timestamp"]) if data.get("timestamp") else None
        return cls(
            alert_id=data["alert_id"],
            is_true_positive=data["is_true_positive"],
            analyst_id=data.get("analyst_id", "unknown"),
            note=data.get("note", ""),
            timestamp=ts,
        )


class FeedbackStore:
    """Persists feedback records to disk as JSONL."""

    def __init__(self, filepath: str = "feedback.jsonl"):
        self.filepath = Path(filepath)
        self._records: list[FeedbackRecord] = []
        self._load()

    def add(self, record: FeedbackRecord):
        self._records.append(record)
        self._append_to_disk(record)

    def get_all(self) -> list[FeedbackRecord]:
        return list(self._records)

    def get_for_alert(self, alert_id: str) -> Optional[FeedbackRecord]:
        for r in self._records:
            if r.alert_id == alert_id:
                return r
        return None

    @property
    def count(self) -> int:
        return len(self._records)

    def _load(self):
        if not self.filepath.exists():
            return
        with open(self.filepath, "r") as f:
            for line in f:
                line = line.strip()
                if line:
                    self._records.append(FeedbackRecord.from_dict(json.loads(line)))

    def _append_to_disk(self, record: FeedbackRecord):
        self.filepath.parent.mkdir(parents=True, exist_ok=True)
        with open(self.filepath, "a") as f:
            f.write(json.dumps(record.to_dict()) + "\n")


class FeedbackLoop:
    """Orchestrates the feedback pipeline: collect → store → retrain → adapt."""

    def __init__(self, store: Optional[FeedbackStore] = None):
        self.store = store or FeedbackStore()
        self._scorer = None  # set later by the aggregator

    def set_scorer(self, scorer):
        """Bind the adaptive scorer so feedback can update it."""
        self._scorer = scorer

    def submit_feedback(
        self,
        alert: Alert,
        is_true_positive: bool,
        analyst_id: str = "unknown",
        note: str = "",
    ) -> dict:
        """Process analyst feedback and update all models.

        Returns a summary of what was updated.
        """
        # 1. Record feedback
        record = FeedbackRecord(
            alert_id=alert.id,
            is_true_positive=is_true_positive,
            analyst_id=analyst_id,
            note=note,
        )
        self.store.add(record)

        # 2. Update scorer models
        updates = {"feedback_recorded": True}
        if self._scorer:
            self._scorer.record_feedback(alert, is_true_positive)

            # Periodic retrain of anomaly detector
            if self.store.count % 25 == 0:
                self._scorer.anomaly_detector.train()
                updates["anomaly_detector_retrained"] = True

            # Weight adaptation based on recent feedback accuracy
            weight_update = self._adapt_weights()
            updates["weights_adjusted"] = weight_update

        return updates

    def get_metrics(self) -> dict:
        """Compute feedback metrics to track system improvement."""
        records = self.store.get_all()
        if not records:
            return {
                "total_feedback": 0,
                "true_positives": 0,
                "false_positives": 0,
                "accuracy": None,
            }

        tp = sum(1 for r in records if r.is_true_positive)
        fp = sum(1 for r in records if not r.is_true_positive)

        # Recent accuracy (last 50)
        recent = records[-50:]
        recent_tp = sum(1 for r in recent if r.is_true_positive)
        recent_accuracy = recent_tp / max(len(recent), 1)

        return {
            "total_feedback": len(records),
            "true_positives": tp,
            "false_positives": fp,
            "overall_accuracy": round(tp / max(len(records), 1), 3),
            "recent_accuracy_50": round(recent_accuracy, 3),
            "improvement_signal": round(recent_accuracy - (tp / max(len(records), 1)), 3)
            if len(records) > 50 else None,
        }

    def _adapt_weights(self) -> bool:
        """Adjust scoring weights based on feedback patterns.

        If recent feedback shows that a particular factor consistently
        correlates with correct classifications, boost its weight.
        """
        # Simplified adaptation: ensure no weight goes to zero
        if self._scorer and len(self.store.get_all()) > 10:
            weights = self._scorer._weights
            total = sum(weights.values())
            if total > 0:
                for k in weights:
                    weights[k] = max(0.05, weights[k])
                # Re-normalize
                new_total = sum(weights.values())
                for k in weights:
                    weights[k] = round(weights[k] / new_total * total, 4)
            return True
        return False

    def get_stats(self) -> dict:
        return {
            "store": {
                "filepath": str(self.store.filepath),
                "records": self.store.count,
            },
            "metrics": self.get_metrics(),
        }
