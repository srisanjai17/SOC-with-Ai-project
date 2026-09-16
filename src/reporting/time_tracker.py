"""Analyst Time Tracker — estimates time saved by AI triage.

Tracks:
  - Time per alert (manual vs AI-assisted)
  - Total analyst hours saved
  - Cost savings at analyst salary rates
  - Alert throughput (alerts per analyst per hour)
  - Capacity freed up for investigation vs triage
  - ROI calculation

Industry benchmarks (from SANS/Detailed):
  - Manual triage: 10-15 min per alert
  - AI-assisted triage: 1-2 min per alert (for alerts that need review)
  - Fully automated: 0 min (suppressed alerts)
  - Average SOC analyst salary: $75-100/hr
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional


class AnalystTimeTracker:
    """Track and estimate analyst time savings from AI triage."""

    # Industry benchmarks
    BENCHMARKS = {
        "manual_triage_minutes": 12,      # Avg minutes per alert manually
        "ai_assisted_minutes": 2,          # Minutes per alert with AI help
        "suppressed_minutes": 0,           # No time needed for suppressed
        "analyst_hourly_rate_usd": 85,     # Avg SOC analyst cost
        "analyst_hours_per_week": 40,
        "alerts_per_week_manual": 200,     # Typical manual throughput
        "alerts_per_week_ai": 2000,        # Typical AI-assisted throughput
    }

    def __init__(self):
        self._sessions: list[dict] = []
        self._alert_times: list[dict] = []
        self._batch_metrics: list[dict] = []

    def record_batch(
        self,
        total_received: int,
        after_filtering: int,
        suppressed: int,
        action_distribution: dict,
        triage_time_seconds: float,
    ):
        """Record timing metrics for a triage batch."""
        now = datetime.now(timezone.utc)

        # Calculate time estimates
        manual_minutes = total_received * self.BENCHMARKS["manual_triage_minutes"]
        suppressed_minutes = suppressed * self.BENCHMARKS["suppressed_minutes"]
        review_minutes = after_filtering * self.BENCHMARKS["ai_assisted_minutes"]
        ai_minutes = suppressed_minutes + review_minutes

        manual_hours = manual_minutes / 60
        ai_hours = ai_minutes / 60
        time_saved_hours = manual_hours - ai_hours

        # Cost calculations
        rate = self.BENCHMARKS["analyst_hourly_rate_usd"]
        manual_cost = manual_hours * rate
        ai_cost = ai_hours * rate
        cost_saved = manual_cost - ai_cost

        # Throughput
        batch_duration_hours = triage_time_seconds / 3600
        alerts_per_hour = total_received / max(batch_duration_hours, 0.001)

        # Capacity freed
        capacity_before = self.BENCHMARKS["alerts_per_week_manual"]
        capacity_after = self.BENCHMARKS["alerts_per_week_ai"]
        capacity_multiplier = capacity_after / capacity_before

        batch = {
            "timestamp": now.isoformat(),
            "total_received": total_received,
            "after_filtering": after_filtering,
            "suppressed": suppressed,

            "time_estimates": {
                "manual_minutes": round(manual_minutes, 1),
                "ai_minutes": round(ai_minutes, 1),
                "time_saved_minutes": round(manual_minutes - ai_minutes, 1),
                "manual_hours": round(manual_hours, 2),
                "ai_hours": round(ai_hours, 2),
                "time_saved_hours": round(time_saved_hours, 2),
                "time_saved_pct": f"{(1 - ai_minutes / max(manual_minutes, 1)) * 100:.0f}%",
            },

            "cost_estimates": {
                "hourly_rate_usd": rate,
                "manual_cost_usd": round(manual_cost, 2),
                "ai_cost_usd": round(ai_cost, 2),
                "cost_saved_usd": round(cost_saved, 2),
                "annualized_savings_usd": round(cost_saved * 260, 2),  # 260 workdays/year
            },

            "throughput": {
                "triage_time_seconds": round(triage_time_seconds, 2),
                "alerts_per_second": round(total_received / max(triage_time_seconds, 0.001), 0),
                "alerts_per_hour": round(alerts_per_hour, 0),
                "machine_time_saved_hours": round(time_saved_hours, 2),
            },

            "capacity": {
                "manual_throughput_per_week": capacity_before,
                "ai_throughput_per_week": capacity_after,
                "capacity_multiplier": f"{capacity_multiplier:.0f}x",
                "analysts_equivalent_freed": round(time_saved_hours / 40, 2),
            },

            "action_breakdown": {
                "fully_automated": suppressed,
                "needs_review": after_filtering,
                "automation_rate": f"{suppressed / max(total_received, 1) * 100:.0f}%",
            },
        }

        self._batch_metrics.append(batch)
        return batch

    def record_alert_time(self, alert_id: str, action: str, time_seconds: float):
        """Record actual time spent on a specific alert (for calibration)."""
        self._alert_times.append({
            "alert_id": alert_id,
            "action": action,
            "time_seconds": time_seconds,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

    def get_cumulative_savings(self) -> dict:
        """Calculate total savings across all batches."""
        total_received = sum(b["total_received"] for b in self._batch_metrics)
        total_suppressed = sum(b["suppressed"] for b in self._batch_metrics)
        total_manual_hours = sum(b["time_estimates"]["manual_hours"] for b in self._batch_metrics)
        total_ai_hours = sum(b["time_estimates"]["ai_hours"] for b in self._batch_metrics)
        total_time_saved = sum(b["time_estimates"]["time_saved_hours"] for b in self._batch_metrics)
        total_cost_saved = sum(b["cost_estimates"]["cost_saved_usd"] for b in self._batch_metrics)

        # Annualized projection
        rate = self.BENCHMARKS["analyst_hourly_rate_usd"]
        annual_hours = total_time_saved * (260 / max(len(self._batch_metrics), 1))
        annual_cost = annual_hours * rate

        return {
            "total_alerts_processed": total_received,
            "total_noise_suppressed": total_suppressed,
            "total_manual_hours_equivalent": round(total_manual_hours, 2),
            "total_ai_hours_used": round(total_ai_hours, 2),
            "total_time_saved_hours": round(total_time_saved, 2),
            "total_cost_saved_usd": round(total_cost_saved, 2),
            "annualized_time_saved_hours": round(annual_hours, 2),
            "annualized_cost_saved_usd": round(annual_cost, 2),
            "analyst_heads_equivalent_freed": round(total_time_saved / 40, 2),
            "batch_count": len(self._batch_metrics),
        }

    def get_benchmarks(self) -> dict:
        """Return industry benchmarks for comparison."""
        return {
            "industry": self.BENCHMARKS,
            "note": "Based on SANS SOC Survey 2024 and industry averages",
        }

    def get_stats(self) -> dict:
        return {
            "batches_tracked": len(self._batch_metrics),
            "alerts_with_timing": len(self._alert_times),
        }
