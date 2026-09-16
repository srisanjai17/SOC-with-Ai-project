"""User Behavior Profiler — tracks per-user activity baselines.

Detects when a user's behavior deviates significantly from their historical
norm: unusual login times, rare source IPs, atypical alert categories, etc.
"""

from __future__ import annotations

import math
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional

import numpy as np


class UserProfile:
    """Rolling profile of a single user's alert-generating behavior."""

    def __init__(self, user_id: str, window_days: int = 30):
        self.user_id = user_id
        self.window_days = window_days
        self._events: list[dict] = []

        # Baseline statistics (updated periodically)
        self.hour_distribution = np.zeros(24)       # P(alert at hour H)
        self.source_ips: dict[str, int] = defaultdict(int)
        self.categories: dict[str, int] = defaultdict(int)
        self.hostnames: dict[str, int] = defaultdict(int)
        self.avg_alerts_per_day: float = 0.0
        self.total_events: int = 0

    def record(self, event: dict):
        """Record an alert event for this user."""
        now = time.time()
        event["_ts"] = now
        self._events.append(event)
        self.total_events += 1

        # Prune old events
        cutoff = now - self.window_days * 86400
        self._events = [e for e in self._events if e["_ts"] >= cutoff]

        # Update distributions
        hour = event.get("hour", datetime.now(timezone.utc).hour)
        self.hour_distribution[hour] += 1

        src_ip = event.get("source_ip", "unknown")
        self.source_ips[src_ip] += 1

        category = event.get("category", "unknown")
        self.categories[category] += 1

        hostname = event.get("hostname", "unknown")
        self.hostnames[hostname] += 1

    def compute_baseline(self):
        """Recompute baseline statistics from accumulated events."""
        if not self._events:
            return

        # Normalize hour distribution
        total = self.hour_distribution.sum()
        if total > 0:
            self.hour_distribution = self.hour_distribution / total

        # Compute avg alerts per day
        now = time.time()
        days_in_window = max((now - self._events[0]["_ts"]) / 86400, 1.0)
        self.avg_alerts_per_day = len(self._events) / days_in_window

    def deviation_score(self, event: dict) -> float:
        """Score how much this event deviates from the user's baseline.

        Returns 0.0 (completely normal) to 1.0 (highly anomalous).
        """
        scores = []

        # 1. Hour deviation
        hour = event.get("hour", datetime.now(timezone.utc).hour)
        expected = self.hour_distribution[hour] if self.total_events > 10 else 0.1
        max_prob = max(self.hour_distribution.max(), 0.01) if self.total_events > 10 else 0.1
        hour_score = 1.0 - (expected / max_prob)
        scores.append(hour_score * 0.3)

        # 2. Source IP novelty
        src_ip = event.get("source_ip", "unknown")
        if self.total_events > 5:
            known_ips = set(self.source_ips.keys())
            ip_score = 0.0 if src_ip in known_ips else 0.8
            # Also score by how rare the IP is among known ones
            if src_ip in known_ips:
                freq = self.source_ips[src_ip] / max(sum(self.source_ips.values()), 1)
                ip_score = max(0.0, 0.5 - freq)  # very common IP = low score
        else:
            ip_score = 0.3  # not enough data
        scores.append(ip_score * 0.3)

        # 3. Category novelty
        category = event.get("category", "unknown")
        if self.total_events > 10:
            total_cat = max(sum(self.categories.values()), 1)
            cat_freq = self.categories.get(category, 0) / total_cat
            cat_score = max(0.0, 1.0 - cat_freq * 3)  # rarely seen = high
        else:
            cat_score = 0.2
        scores.append(cat_score * 0.2)

        # 4. Volume anomaly
        if self.avg_alerts_per_day > 0:
            recent_count = len([e for e in self._events if e["_ts"] > time.time() - 3600])
            expected_hourly = self.avg_alerts_per_day / 24
            volume_ratio = recent_count / max(expected_hourly, 0.01)
            volume_score = min(1.0, max(0.0, (volume_ratio - 2.0) / 5.0))
        else:
            volume_score = 0.2
        scores.append(volume_score * 0.2)

        return min(sum(scores), 1.0)


class UserBehaviorProfiler:
    """Manages per-user profiles and computes behavioral deviation scores."""

    def __init__(self):
        self._profiles: dict[str, UserProfile] = {}

    def score_event(self, user: str, event: dict) -> float:
        """Score how anomalous this event is relative to the user's baseline."""
        if not user or user == "unknown":
            return 0.3  # no user context = neutral

        profile = self._get_or_create(user)
        profile.record(event)
        return profile.deviation_score(event)

    def get_user_stats(self, user: str) -> Optional[dict]:
        """Get summary stats for a user profile."""
        profile = self._profiles.get(user)
        if not profile:
            return None
        return {
            "user_id": profile.user_id,
            "total_events": profile.total_events,
            "avg_alerts_per_day": round(profile.avg_alerts_per_day, 2),
            "known_source_ips": len(profile.source_ips),
            "known_categories": dict(profile.categories),
            "known_hosts": len(profile.hostnames),
        }

    def get_stats(self) -> dict:
        return {
            "tracked_users": len(self._profiles),
            "profiles": {
                uid: {"events": p.total_events}
                for uid, p in self._profiles.items()
            },
        }

    def _get_or_create(self, user: str) -> UserProfile:
        if user not in self._profiles:
            self._profiles[user] = UserProfile(user)
        return self._profiles[user]
