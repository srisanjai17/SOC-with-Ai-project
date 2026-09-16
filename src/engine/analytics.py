"""Advanced analytics engine for SOC operational metrics.

Tracks MTTR, false positive trends, model drift detection, SLA monitoring,
and provides predictive insights for SOC leadership.
"""

from __future__ import annotations

import math
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class IncidentMetrics:
    """Metrics for a single incident lifecycle."""
    incident_id: str
    created_at: float
    resolved_at: Optional[float] = None
    closed_at: Optional[float] = None
    escalated_at: Optional[float] = None
    severity: str = "medium"
    category: str = ""
    source_ip: str = ""
    assigned_to: str = ""
    containment_triggered: bool = False
    sla_deadline: Optional[float] = None
    sla_breached: bool = False
    feedback_count: int = 0


@dataclass
class FeedbackEntry:
    """Analyst feedback entry with timestamp."""
    alert_id: str
    is_true_positive: bool
    analyst_id: str
    timestamp: float
    confidence_before: float = 0.0
    confidence_after: float = 0.0


class SOCAnalytics:
    """Comprehensive SOC analytics engine."""

    # SLA thresholds in seconds
    SLA_THRESHOLDS = {
        "critical": 3600,       # 1 hour
        "high": 14400,          # 4 hours
        "medium": 86400,        # 24 hours
        "low": 259200,          # 72 hours
    }

    def __init__(self):
        self._incidents: dict[str, IncidentMetrics] = {}
        self._feedback_history: list[FeedbackEntry] = []
        self._triage_history: deque = deque(maxlen=50_000)
        self._hourly_stats: dict[str, dict] = {}  # "YYYY-MM-DD HH" -> stats
        self._daily_stats: dict[str, dict] = {}   # "YYYY-MM-DD" -> stats
        self._model_scores: deque = deque(maxlen=10_000)
        self._fp_rate_history: deque = deque(maxlen=1_000)

    #  Incident Lifecycle Tracking 

    def record_incident(self, incident_id: str, severity: str = "medium",
                        category: str = "", source_ip: str = "") -> IncidentMetrics:
        """Record a new incident and set SLA deadline."""
        now = time.time()
        sla_seconds = self.SLA_THRESHOLDS.get(severity, 86400)

        metrics = IncidentMetrics(
            incident_id=incident_id,
            created_at=now,
            severity=severity,
            category=category,
            source_ip=source_ip,
            sla_deadline=now + sla_seconds,
        )
        self._incidents[incident_id] = metrics
        return metrics

    def resolve_incident(self, incident_id: str) -> Optional[dict]:
        """Mark incident as resolved and compute MTTR."""
        inc = self._incidents.get(incident_id)
        if not inc:
            return None

        now = time.time()
        inc.resolved_at = now
        mttr = now - inc.created_at

        if inc.sla_deadline and now > inc.sla_deadline:
            inc.sla_breached = True

        return {
            "incident_id": incident_id,
            "mttr_seconds": round(mttr, 1),
            "mttr_human": self._format_duration(mttr),
            "sla_breached": inc.sla_breached,
            "was_escalated": inc.escalated_at is not None,
        }

    def escalate_incident(self, incident_id: str) -> bool:
        inc = self._incidents.get(incident_id)
        if inc:
            inc.escalated_at = time.time()
            return True
        return False

    def close_incident(self, incident_id: str) -> bool:
        inc = self._incidents.get(incident_id)
        if inc:
            inc.closed_at = time.time()
            return True
        return False

    #  Feedback Tracking 

    def record_feedback(self, alert_id: str, is_true_positive: bool,
                        analyst_id: str = "unknown",
                        confidence_before: float = 0.0,
                        confidence_after: float = 0.0) -> FeedbackEntry:
        entry = FeedbackEntry(
            alert_id=alert_id,
            is_true_positive=is_true_positive,
            analyst_id=analyst_id,
            timestamp=time.time(),
            confidence_before=confidence_before,
            confidence_after=confidence_after,
        )
        self._feedback_history.append(entry)

        # Track FP rate
        total = len(self._feedback_history)
        fps = sum(1 for f in self._feedback_history if not f.is_true_positive)
        self._fp_rate_history.append(fps / max(total, 1))

        return entry

    #  Triage Tracking 

    def record_triage(self, total: int, kept: int, suppressed: int,
                      action_distribution: Optional[dict] = None):
        now = time.time()
        hour_key = time.strftime("%Y-%m-%d %H", time.gmtime(now))
        day_key = time.strftime("%Y-%m-%d", time.gmtime(now))

        # Hourly stats
        if hour_key not in self._hourly_stats:
            self._hourly_stats[hour_key] = {
                "received": 0, "kept": 0, "suppressed": 0,
                "triage_count": 0, "actions": defaultdict(int),
            }
        h = self._hourly_stats[hour_key]
        h["received"] += total
        h["kept"] += kept
        h["suppressed"] += suppressed
        h["triage_count"] += 1
        if action_distribution:
            for k, v in action_distribution.items():
                h["actions"][k] += v

        # Daily stats
        if day_key not in self._daily_stats:
            self._daily_stats[day_key] = {
                "received": 0, "kept": 0, "suppressed": 0,
                "incidents": 0, "mttr_values": [],
            }
        d = self._daily_stats[day_key]
        d["received"] += total
        d["kept"] += kept
        d["suppressed"] += suppressed

        self._triage_history.append({
            "timestamp": now,
            "total": total,
            "kept": kept,
            "suppressed": suppressed,
        })

    #  Model Score Tracking 

    def record_model_scores(self, scores: list[float]):
        """Record model output scores for drift detection."""
        self._model_scores.extend(scores)

    #  Analytics Queries 

    def get_operational_metrics(self) -> dict:
        """Get comprehensive operational metrics."""
        now = time.time()
        last_24h = now - 86400
        last_7d = now - 604800

        # MTTR calculation
        resolved = [i for i in self._incidents.values() if i.resolved_at]
        mttr_values = [i.resolved_at - i.created_at for i in resolved]
        avg_mttr = sum(mttr_values) / len(mttr_values) if mttr_values else 0

        # Recent MTTR
        recent_resolved = [i for i in resolved if i.resolved_at >= last_24h]
        recent_mttr = [i.resolved_at - i.created_at for i in recent_resolved]
        avg_mttr_24h = sum(recent_mttr) / len(recent_mttr) if recent_mttr else 0

        # SLA metrics
        all_incidents = list(self._incidents.values())
        active = [i for i in all_incidents if not i.resolved_at]
        breached = [i for i in all_incidents if i.sla_breached]
        at_risk = [i for i in active if i.sla_deadline and i.sla_deadline < now + 3600]

        # FP rate
        total_feedback = len(self._feedback_history)
        fps = sum(1 for f in self._feedback_history if not f.is_true_positive)
        current_fp_rate = fps / max(total_feedback, 1)

        # FP rate trend
        fp_trend = "stable"
        if len(self._fp_rate_history) >= 10:
            recent = list(self._fp_rate_history)[-10:]
            older = list(self._fp_rate_history)[-20:-10] if len(self._fp_rate_history) >= 20 else list(self._fp_rate_history)[:len(recent)]
            if older:
                recent_avg = sum(recent) / len(recent)
                older_avg = sum(older) / len(older)
                if recent_avg < older_avg * 0.9:
                    fp_trend = "improving"
                elif recent_avg > older_avg * 1.1:
                    fp_trend = "degrading"

        # Model drift detection
        drift = self._detect_model_drift()

        # Volume trend
        volume_trend = self._compute_volume_trend()

        return {
            "mttr": {
                "overall_seconds": round(avg_mttr, 1),
                "overall_human": self._format_duration(avg_mttr),
                "last_24h_seconds": round(avg_mttr_24h, 1),
                "last_24h_human": self._format_duration(avg_mttr_24h),
                "target_seconds": 3600,
                "target_human": "1h",
                "compliance": "MET" if avg_mttr_24h <= 3600 or not recent_mttr else "BREACHED",
            },
            "false_positive_rate": {
                "current": round(current_fp_rate * 100, 1),
                "total_feedback": total_feedback,
                "true_positives": total_feedback - fps,
                "false_positives": fps,
                "trend": fp_trend,
                "target": 15.0,
            },
            "sla": {
                "active_incidents": len(active),
                "breached_total": len(breached),
                "at_risk_next_hour": len(at_risk),
                "compliance_rate": round(
                    (1 - len(breached) / max(len(all_incidents), 1)) * 100, 1
                ),
                "thresholds": {
                    k: self._format_duration(v)
                    for k, v in self.SLA_THRESHOLDS.items()
                },
            },
            "incidents": {
                "total": len(all_incidents),
                "active": len(active),
                "resolved": len(resolved),
                "escalated": len([i for i in all_incidents if i.escalated_at]),
                "containment_triggered": len([i for i in all_incidents if i.containment_triggered]),
            },
            "model_drift": drift,
            "volume_trend": volume_trend,
        }

    def get_trend_data(self, days: int = 7) -> dict:
        """Get daily trend data for charts."""
        now = time.time()
        days_data = []

        for i in range(days):
            day_start = now - (i + 1) * 86400
            day_end = now - i * 86400
            day_key = time.strftime("%Y-%m-%d", time.gmtime(day_end))

            d = self._daily_stats.get(day_key, {
                "received": 0, "kept": 0, "suppressed": 0, "incidents": 0,
            })

            # FP rate for the day
            day_feedback = [
                f for f in self._feedback_history
                if day_start <= f.timestamp < day_end
            ]
            day_fps = sum(1 for f in day_feedback if not f.is_true_positive)
            day_fp_rate = (day_fps / max(len(day_feedback), 1)) * 100

            days_data.append({
                "date": day_key,
                "received": d["received"],
                "kept": d["kept"],
                "suppressed": d["suppressed"],
                "noise_reduction": round(
                    (1 - d["kept"] / max(d["received"], 1)) * 100, 1
                ),
                "fp_rate": round(day_fp_rate, 1),
            })

        return {
            "days": list(reversed(days_data)),
            "summary": {
                "avg_daily_received": round(
                    sum(d["received"] for d in days_data) / max(days, 1)
                ),
                "avg_daily_kept": round(
                    sum(d["kept"] for d in days_data) / max(days, 1)
                ),
                "avg_noise_reduction": round(
                    sum(d["noise_reduction"] for d in days_data) / max(days, 1), 1
                ),
            },
        }

    def get_hourly_heatmap(self, hours: int = 24) -> list[dict]:
        """Get hourly alert volume for heatmap visualization."""
        now = time.time()
        heatmap = []

        for i in range(hours):
            hour_start = now - (i + 1) * 3600
            hour_key = time.strftime("%Y-%m-%d %H", time.gmtime(hour_start))
            stats = self._hourly_stats.get(hour_key, {
                "received": 0, "kept": 0, "suppressed": 0,
            })
            heatmap.append({
                "hour": hour_key,
                "received": stats["received"],
                "kept": stats["kept"],
                "suppressed": stats["suppressed"],
            })

        return list(reversed(heatmap))

    def _detect_model_drift(self) -> dict:
        """Detect if model scores are drifting from baseline."""
        if len(self._model_scores) < 100:
            return {"status": "insufficient_data", "samples": len(self._model_scores)}

        scores = list(self._model_scores)
        recent = scores[-500:]
        baseline = scores[:min(500, len(scores) - 500)]

        if not baseline:
            return {"status": "insufficient_baseline", "samples": len(scores)}

        recent_mean = sum(recent) / len(recent)
        baseline_mean = sum(baseline) / len(baseline)
        recent_std = math.sqrt(sum((s - recent_mean) ** 2 for s in recent) / len(recent))
        baseline_std = math.sqrt(sum((s - baseline_mean) ** 2 for s in baseline) / len(baseline))

        drift_magnitude = abs(recent_mean - baseline_mean) / max(baseline_std, 0.001)

        status = "stable"
        if drift_magnitude > 2.0:
            status = "significant_drift"
        elif drift_magnitude > 1.0:
            status = "moderate_drift"

        return {
            "status": status,
            "drift_magnitude": round(drift_magnitude, 2),
            "recent_mean": round(recent_mean, 4),
            "baseline_mean": round(baseline_mean, 4),
            "recent_std": round(recent_std, 4),
            "baseline_std": round(baseline_std, 4),
            "recommendation": (
                "Retrain models with recent data" if status == "significant_drift"
                else "Monitor closely" if status == "moderate_drift"
                else "No action needed"
            ),
        }

    def _compute_volume_trend(self) -> dict:
        """Compute alert volume trend."""
        if len(self._triage_history) < 2:
            return {"direction": "insufficient_data"}

        recent = list(self._triage_history)[-20:]
        older = list(self._triage_history)[-40:-20] if len(self._triage_history) >= 40 else list(self._triage_history)[:-20]

        if not older:
            return {"direction": "insufficient_data"}

        recent_avg = sum(r["total"] for r in recent) / len(recent)
        older_avg = sum(r["total"] for r in older) / len(older)

        if recent_avg > older_avg * 1.2:
            direction = "increasing"
        elif recent_avg < older_avg * 0.8:
            direction = "decreasing"
        else:
            direction = "stable"

        return {
            "direction": direction,
            "recent_avg": round(recent_avg, 1),
            "older_avg": round(older_avg, 1),
            "change_pct": round(
                ((recent_avg - older_avg) / max(older_avg, 1)) * 100, 1
            ),
        }

    @staticmethod
    def _format_duration(seconds: float) -> str:
        """Format seconds into human-readable duration."""
        if seconds < 60:
            return f"{seconds:.0f}s"
        elif seconds < 3600:
            return f"{seconds / 60:.1f}m"
        elif seconds < 86400:
            return f"{seconds / 3600:.1f}h"
        else:
            return f"{seconds / 86400:.1f}d"


# Singleton
soc_analytics = SOCAnalytics()
