"""False Positive Reduction Tracker — measures how much noise the AI removes.

Tracks:
  - Raw alert volume vs AI-filtered volume
  - False positive rate (from analyst feedback)
  - Suppression rate by filter rule
  - FP rate trend over time
  - Category-level FP breakdown
  - Comparison: manual triage FP rate vs AI triage FP rate

Industry baseline: ~85% of SOC alerts are false positives.
Target: reduce to <20% with AI filtering.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone, timedelta
from typing import Optional

from src.models import Alert, TriageResult


class FalsePositiveTracker:
    """Track and report false positive reduction metrics."""

    INDUSTRY_FP_RATE = 0.85  # 85% of alerts are FPs (industry avg)

    def __init__(self):
        self._batches: list[dict] = []
        self._feedback: list[dict] = []
        self._category_fps: dict[str, dict] = defaultdict(lambda: {"total": 0, "fp": 0, "tp": 0})
        self._filter_rule_stats: dict[str, int] = defaultdict(int)
        self._hourly_volume: dict[str, int] = defaultdict(int)

    def record_batch(
        self,
        alerts: list[Alert],
        results: list[TriageResult],
        suppressed: int,
        filter_stats: dict,
    ):
        """Record a triage batch for FP analysis."""
        now = datetime.now(timezone.utc)
        batch = {
            "timestamp": now.isoformat(),
            "total_received": len(alerts),
            "after_filtering": len(results),
            "suppressed": suppressed,
            "suppression_rate": round(suppressed / max(len(alerts), 1), 3),
        }
        self._batches.append(batch)

        # Track filter rule effectiveness
        for rule in filter_stats.get("active_rules", []):
            self._filter_rule_stats[rule] += 1

        # Hourly volume tracking
        hour_key = now.strftime("%Y-%m-%d-%H")
        self._hourly_volume[hour_key] += len(alerts)

        # Category-level tracking
        for alert in alerts:
            self._category_fps[alert.category]["total"] += 1

    def record_feedback(self, alert: Alert, is_true_positive: bool):
        """Record analyst feedback for FP calculation."""
        cat = alert.category
        if is_true_positive:
            self._category_fps[cat]["tp"] += 1
        else:
            self._category_fps[cat]["fp"] += 1

        self._feedback.append({
            "alert_id": alert.id,
            "category": cat,
            "is_tp": is_true_positive,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

    def get_reduction_metrics(self) -> dict:
        """Calculate FP reduction metrics."""
        total_received = sum(b["total_received"] for b in self._batches)
        total_suppressed = sum(b["suppressed"] for b in self._batches)
        total_after = sum(b["after_filtering"] for b in self._batches)

        # Feedback-based FP rate
        total_feedback = len(self._feedback)
        fp_count = sum(1 for f in self._feedback if not f["is_tp"])
        tp_count = sum(1 for f in self._feedback if f["is_tp"])

        # Estimate: if we hadn't filtered, FP rate would be industry avg
        estimated_unfiltered_fps = int(total_received * self.INDUSTRY_FP_RATE)
        actual_fps_after = fp_count  # FPs that made it through filtering

        # Reduction calculation
        if total_received > 0:
            noise_reduction = total_suppressed / total_received
            # What percentage of FPs did we catch?
            estimated_fps_caught = estimated_unfiltered_fps - actual_fps_after
            fp_catch_rate = max(0, estimated_fps_caught / max(estimated_unfiltered_fps, 1))
        else:
            noise_reduction = 0
            fp_catch_rate = 0

        # Category breakdown
        category_breakdown = {}
        for cat, counts in self._category_fps.items():
            total = counts["total"]
            fp = counts["fp"]
            tp = counts["tp"]
            category_breakdown[cat] = {
                "total": total,
                "false_positives": fp,
                "true_positives": tp,
                "fp_rate": round(fp / max(fp + tp, 1), 3),
                "fp_rate_pct": f"{fp / max(fp + tp, 1) * 100:.1f}%",
            }

        return {
            "total_received": total_received,
            "total_suppressed": total_suppressed,
            "total_after_filtering": total_after,
            "suppression_rate": round(noise_reduction, 3),
            "suppression_rate_pct": f"{noise_reduction * 100:.1f}%",

            "industry_baseline": {
                "typical_fp_rate": f"{self.INDUSTRY_FP_RATE * 100:.0f}%",
                "description": "85% of SOC alerts are false positives (industry average)",
            },

            "ai_performance": {
                "feedback_received": total_feedback,
                "confirmed_fps": fp_count,
                "confirmed_tps": tp_count,
                "estimated_fp_catch_rate": round(fp_catch_rate, 3),
                "estimated_fp_catch_rate_pct": f"{fp_catch_rate * 100:.1f}%",
            },

            "reduction_summary": {
                "alerts_before_ai": total_received,
                "alerts_after_ai": total_after,
                "noise_removed": total_suppressed,
                "noise_removed_pct": f"{noise_reduction * 100:.1f}%",
                "analyst_view_reduction": f"{(1 - total_after / max(total_received, 1)) * 100:.0f}%",
                "equivalent_manual_fp_catch": f"{fp_catch_rate * 100:.0f}%",
            },

            "category_breakdown": category_breakdown,
            "filter_rule_effectiveness": dict(self._filter_rule_stats),
        }

    def get_trend(self, hours: int = 24) -> list[dict]:
        """Get hourly FP trend data."""
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        return [
            b for b in self._batches
            if datetime.fromisoformat(b["timestamp"]) > cutoff
        ]

    def get_stats(self) -> dict:
        return {
            "total_batches": len(self._batches),
            "total_feedback": len(self._feedback),
            "confirmed_fps": sum(1 for f in self._feedback if not f["is_tp"]),
        }
