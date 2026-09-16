"""Anomaly Detection Engine — Isolation Forest + statistical baselines.

This module trains on historical alert patterns to detect anomalous alerts
that deviate from the norm.  It operates in two modes:

1. **Isolation Forest** — unsupervised ML that flags multivariate outliers
   across features like alert volume, source diversity, time-of-day, etc.

2. **Statistical baselines** — per-source rolling averages that detect
   spikes (e.g., 10x normal alert rate from one IP).

Both models run in the background and produce anomaly scores that feed into
the prioritization pipeline.
"""

from __future__ import annotations

import math
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Optional

import numpy as np
import logging

logger = logging.getLogger(__name__)

# Isolation Forest from scikit-learn
try:
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    HAS_SKLEARN = True
except ImportError as exc:
    logger.debug("Optional dependency not available: %s" % exc)
    HAS_SKLEARN = False


class RollingStatistics:
    """Per-key rolling statistics for detecting spikes."""

    def __init__(self, window_minutes: int = 60, max_history: int = 1000):
        self.window = timedelta(minutes=window_minutes)
        self.max_history = max_history
        self._counts: dict[str, list[float]] = defaultdict(list)

    def record(self, key: str, timestamp: float):
        """Record an event timestamp for a given key."""
        self._counts[key].append(timestamp)
        # Prune old entries
        cutoff = timestamp - self.window.total_seconds()
        self._counts[key] = [
            t for t in self._counts[key] if t >= cutoff
        ]

    def rate(self, key: str, now: float) -> float:
        """Current rate (events per minute) for a key."""
        cutoff = now - self.window.total_seconds()
        recent = [t for t in self._counts.get(key, []) if t >= cutoff]
        minutes = self.window.total_seconds() / 60.0
        return len(recent) / max(minutes, 0.01)

    def baseline(self, key: str) -> tuple[float, float]:
        """Return (mean, std_dev) of recent rates."""
        rates = []
        now = time.time()
        # Sample every minute of the window
        for offset in range(int(self.window.total_seconds() / 60)):
            t = now - offset * 60
            rates.append(self.rate(key, t))
        arr = np.array(rates) if rates else np.array([0.0])
        return float(np.mean(arr)), float(np.std(arr) + 0.01)


class AnomalyDetector:
    """Combined Isolation Forest + statistical baseline anomaly detector."""

    def __init__(
        self,
        contamination: float = 0.05,
        min_samples_for_training: int = 50,
        z_score_threshold: float = 3.0,
    ):
        self.contamination = contamination
        self.min_samples = min_samples_for_training
        self.z_threshold = z_score_threshold

        # Rolling statistics for rate-based detection
        self.ip_stats = RollingStatistics(window_minutes=60)
        self.user_stats = RollingStatistics(window_minutes=60)
        self.hostname_stats = RollingStatistics(window_minutes=60)

        # Isolation Forest model
        self._model: Optional[IsolationForest] = None
        self._scaler: Optional[StandardScaler] = None
        self._trained = False

        # Training data buffer
        self._feature_buffer: list[list[float]] = []
        self._max_buffer = 2000

        # Per-source history for feature extraction
        self._source_history: dict[str, list[float]] = defaultdict(list)

    def observe(self, alert_features: dict) -> float:
        """Record an alert's features and return an anomaly score (0.0 = normal, 1.0 = anomalous).

        `alert_features` should contain numeric values such as:
          - source_alert_count (recent count from this source)
          - category_entropy (diversity of categories)
          - time_of_day (0-23)
          - severity_numeric (0-4)
          - asset_criticality (0-1)
          - confidence (0-1)
          - hour_sin, hour_cos (cyclical time encoding)
          - source_diversity (unique sources in recent window)
        """
        feature_vec = self._extract_features(alert_features)

        # Record for rolling stats
        now = time.time()
        src_ip = alert_features.get("source_ip", "unknown")
        user = alert_features.get("user", "unknown")
        hostname = alert_features.get("hostname", "unknown")
        self.ip_stats.record(src_ip, now)
        self.user_stats.record(user, now)
        self.hostname_stats.record(hostname, now)

        # Add to training buffer
        self._feature_buffer.append(feature_vec)
        if len(self._feature_buffer) > self._max_buffer:
            self._feature_buffer = self._feature_buffer[-self._max_buffer:]

        # Auto-train when enough samples accumulate (only once, not every call)
        if not self._trained and len(self._feature_buffer) >= self.min_samples:
            self.train()

        # Compute anomaly score
        score = self._compute_score(feature_vec, src_ip, user, hostname)
        return score

    def compute_rate_anomaly(self, key: str, category: str = "ip") -> float:
        """Check if a source is generating alerts at an anomalous rate."""
        stats = {
            "ip": self.ip_stats,
            "user": self.user_stats,
            "hostname": self.hostname_stats,
        }.get(category, self.ip_stats)

        now = time.time()
        current_rate = stats.rate(key, now)
        mean, std = stats.baseline(key)

        z_score = (current_rate - mean) / max(std, 0.001)
        # Map z-score to 0-1 anomaly score using sigmoid
        return 1.0 / (1.0 + math.exp(-max(z_score - 2.0, -5.0)))

    def train(self):
        """Retrain the Isolation Forest on accumulated data."""
        if not HAS_SKLEARN:
            return
        if len(self._feature_buffer) < self.min_samples:
            return

        X = np.array(self._feature_buffer)
        self._scaler = StandardScaler()
        X_scaled = self._scaler.fit_transform(X)

        self._model = IsolationForest(
            contamination=self.contamination,
            n_estimators=100,
            max_samples="auto",
            random_state=42,
        )
        self._model.fit(X_scaled)
        self._trained = True

    @property
    def is_trained(self) -> bool:
        return self._trained

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _extract_features(self, raw: dict) -> list[float]:
        """Convert raw alert metadata into a numeric feature vector."""
        now = datetime.now(timezone.utc)
        hour = now.hour

        return [
            float(raw.get("source_alert_count", 0)),
            float(raw.get("category_entropy", 0)),
            float(hour),
            float(math.sin(2 * math.pi * hour / 24)),
            float(math.cos(2 * math.pi * hour / 24)),
            float(raw.get("severity_numeric", 2)),
            float(raw.get("asset_criticality", 0.5)),
            float(raw.get("confidence", 0.5)),
            float(raw.get("source_diversity", 1)),
            float(raw.get("port_rarity", 0.5)),
            float(raw.get("domain_age_days", 100)),
        ]

    def _compute_score(
        self, feature_vec: list[float], src_ip: str, user: str, hostname: str
    ) -> float:
        scores = []

        # 1. Isolation Forest score (if trained)
        if self._trained and self._model and self._scaler:
            X = np.array([feature_vec])
            X_scaled = self._scaler.transform(X)
            # decision_function: negative = anomalous
            raw_score = self._model.decision_function(X_scaled)[0]
            # Normalize to 0-1 (more negative = more anomalous)
            iso_score = 1.0 / (1.0 + math.exp(raw_score * 3))
            scores.append(iso_score)

        # 2. Rate anomaly per source
        ip_rate = self.compute_rate_anomaly(src_ip, "ip")
        user_rate = self.compute_rate_anomaly(user, "user")
        host_rate = self.compute_rate_anomaly(hostname, "hostname")
        scores.append(ip_rate * 0.5)
        scores.append(user_rate * 0.3)
        scores.append(host_rate * 0.2)

        # Combine: take the max (any anomaly detector flagging = anomalous)
        return min(max(scores) if scores else 0.0, 1.0)

    def get_stats(self) -> dict:
        return {
            "trained": self._trained,
            "training_samples": len(self._feature_buffer),
            "min_samples_for_training": self.min_samples,
        }
