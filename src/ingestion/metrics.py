"""Baseline Metrics Tracker — tracks SOC performance metrics over time.

Defines and monitors key metrics:
  - Total alert volume (per hour, per day)
  - False positive rate (from analyst feedback)
  - Mean time to triage (alert creation → analyst action)
  - Alert suppression rate
  - Category distribution
  - Severity distribution
  - Analyst time per alert (estimated)
  - Cost savings from automation

These baselines allow the system to measure its own impact:
  "Before AI triage: 10,000 alerts → 500 analyst-hours
   After AI triage: 10,000 alerts → 50 analyst-hours (90% reduction)"
"""

from __future__ import annotations

import json
import time
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional

from src.models import Alert, TriageResult


class BaselineMetrics:
    """Track and report SOC baseline metrics."""

    # Industry benchmarks (for comparison)
    INDUSTRY_BENCHMARKS = {
        "alerts_per analyst_per_day": 100,
        "false_positive_rate": 0.85,  # 85% of alerts are FPs
        "mean_time_to_triage_minutes": 15,
        "alerts_per_day_small_soc": 5000,
        "alerts_per_day_large_soc": 500000,
        "analyst_cost_per_hour_usd": 75,
        "automation_rate_target": 0.70,
    }

    def __init__(self, persist_path: Optional[str] = None):
        self.persist_path = Path(persist_path) if persist_path else None
        self._counters: dict[str, int] = defaultdict(int)
        self._timers: dict[str, list[float]] = defaultdict(list)
        self._distributions: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self._timestamps: list[datetime] = []
        self._triage_times: list[float] = []
        self._batch_metrics: list[dict] = []

    def record_batch(
        self,
        alerts: list[Alert],
        results: list[TriageResult],
        suppressed: int,
        triage_time_seconds: float,
    ):
        """Record metrics for a complete triage batch."""
        now = datetime.now(timezone.utc)

        # Volume
        self._counters["total_alerts"] += len(alerts)
        self._counters["total_triaged"] += len(results)
        self._counters["total_suppressed"] += suppressed
        self._counters["batch_count"] += 1

        # Timing
        self._triage_times.append(triage_time_seconds)

        # Severity distribution
        for alert in alerts:
            self._distributions["severity"][alert.severity] += 1

        # Action distribution
        for result in results:
            action = result.action if isinstance(result.action, str) else result.action.value
            self._distributions["action"][action] += 1

        # Category distribution
        for alert in alerts:
            self._distributions["category"][alert.category] += 1

        # Source distribution
        for alert in alerts:
            self._distributions["source"][alert.source] += 1

        # Source IP concentration (top talkers)
        for alert in alerts:
            if alert.metadata.source_ip:
                self._distributions["source_ip"][alert.metadata.source_ip] += 1

        # Record timestamp
        self._timestamps.append(now)

        # Build batch summary
        batch = {
            "timestamp": now.isoformat(),
            "total_alerts": len(alerts),
            "triaged": len(results),
            "suppressed": suppressed,
            "suppression_rate": round(suppressed / max(len(alerts), 1), 3),
            "triage_time_seconds": round(triage_time_seconds, 2),
            "alerts_per_second": round(len(alerts) / max(triage_time_seconds, 0.001), 0),
            "action_distribution": dict(self._distributions["action"]),
        }
        self._batch_metrics.append(batch)

        return batch

    def record_feedback(self, is_true_positive: bool):
        """Record analyst feedback."""
        self._counters["total_feedback"] += 1
        if is_true_positive:
            self._counters["true_positives"] += 1
        else:
            self._counters["false_positives"] += 1

    def get_summary(self) -> dict:
        """Generate a comprehensive metrics summary."""
        total = self._counters["total_alerts"]
        triaged = self._counters["total_triaged"]
        suppressed = self._counters["total_suppressed"]
        feedback_total = self._counters["total_feedback"]
        tp = self._counters["true_positives"]
        fp = self._counters["false_positives"]

        # Average triage time
        avg_triage = (
            sum(self._triage_times) / len(self._triage_times)
            if self._triage_times else 0
        )

        # Suppression rate
        suppression_rate = suppressed / max(total, 1)

        # FP rate from feedback
        fp_rate = fp / max(feedback_total, 1)

        # Estimated analyst time saved
        # Industry avg: 15 min per alert for manual triage
        manual_minutes = total * self.INDUSTRY_BENCHMARKS["mean_time_to_triage_minutes"]
        automated_minutes = triaged * 2  # 2 min per alert with AI assistance
        time_saved_hours = (manual_minutes - automated_minutes) / 60

        # Cost savings
        cost_saved = time_saved_hours * self.INDUSTRY_BENCHMARKS["analyst_cost_per_hour_usd"]

        # Top source IPs
        top_ips = sorted(
            self._distributions["source_ip"].items(),
            key=lambda x: x[1], reverse=True
        )[:10]

        return {
            "total_alerts_received": total,
            "total_triaged": triaged,
            "total_suppressed": suppressed,
            "suppression_rate": round(suppression_rate, 3),
            "suppression_rate_pct": f"{suppression_rate * 100:.1f}%",
            "batch_count": self._counters["batch_count"],

            # Feedback metrics
            "feedback": {
                "total": feedback_total,
                "true_positives": tp,
                "false_positives": fp,
                "false_positive_rate": round(fp_rate, 3),
                "false_positive_rate_pct": f"{fp_rate * 100:.1f}%",
                "true_positive_rate": round(tp / max(feedback_total, 1), 3),
            },

            # Timing
            "timing": {
                "avg_triage_time_seconds": round(avg_triage, 2),
                "total_triage_time_seconds": round(sum(self._triage_times), 2),
                "avg_alerts_per_second": round(
                    total / max(sum(self._triage_times), 0.001), 0
                ),
            },

            # Impact (vs industry benchmarks)
            "impact": {
                "estimated_manual_hours": round(manual_minutes / 60, 1),
                "estimated_automated_hours": round(automated_minutes / 60, 1),
                "time_saved_hours": round(time_saved_hours, 1),
                "time_saved_pct": f"{(1 - automated_minutes / max(manual_minutes, 1)) * 100:.0f}%",
                "estimated_cost_saved_usd": round(cost_saved, 2),
                "automation_rate": round(1 - (triaged / max(total, 1)), 3),
                "automation_rate_pct": f"{(1 - triaged / max(total, 1)) * 100:.0f}%",
            },

            # Distributions
            "distributions": {
                "severity": dict(self._distributions["severity"]),
                "action": dict(self._distributions["action"]),
                "category": dict(self._distributions["category"]),
                "source": dict(self._distributions["source"]),
                "top_source_ips": top_ips,
            },

            # Industry comparison
            "industry_comparison": {
                "our_suppression_rate": f"{suppression_rate * 100:.1f}%",
                "industry_fp_rate": f"{self.INDUSTRY_BENCHMARKS['false_positive_rate'] * 100:.0f}%",
                "our_fp_rate": f"{fp_rate * 100:.1f}%" if feedback_total > 0 else "N/A (no feedback yet)",
                "target_automation_rate": f"{self.INDUSTRY_BENCHMARKS['automation_rate_target'] * 100:.0f}%",
                "our_automation_rate": f"{(1 - triaged / max(total, 1)) * 100:.0f}%",
            },
        }

    def get_time_series(self, hours: int = 24) -> list[dict]:
        """Get batch metrics as a time series for charting."""
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        return [
            b for b in self._batch_metrics
            if datetime.fromisoformat(b["timestamp"]) > cutoff
        ]

    def persist(self):
        """Save metrics to disk."""
        if not self.persist_path:
            return
        self.persist_path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "counters": dict(self._counters),
            "batch_metrics": self._batch_metrics[-100:],  # Keep last 100 batches
        }
        with open(self.persist_path, "w") as f:
            json.dump(data, f, indent=2, default=str)

    def load(self):
        """Load persisted metrics."""
        if not self.persist_path or not self.persist_path.exists():
            return
        with open(self.persist_path) as f:
            data = json.load(f)
        self._counters.update(data.get("counters", {}))
        self._batch_metrics = data.get("batch_metrics", [])

    def get_stats(self) -> dict:
        """Quick stats for the API."""
        return {
            "total_alerts": self._counters["total_alerts"],
            "total_suppressed": self._counters["total_suppressed"],
            "total_feedback": self._counters["total_feedback"],
            "batch_count": self._counters["batch_count"],
        }
