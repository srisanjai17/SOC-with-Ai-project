"""Alert Filter — removes noise, duplicates, and low-value alerts.

The filter applies a pipeline of rules that can suppress or auto-close
alerts before they ever reach an analyst's queue.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from src.models import Alert, AlertSeverity, TriageAction


class FilterRule:
    """Base class for a single filter rule."""

    def __init__(self, name: str, enabled: bool = True):
        self.name = name
        self.enabled = enabled

    def evaluate(self, alert: Alert, context: "FilterContext") -> Optional[TriageAction]:
        """Return an action to take, or None to pass the alert through."""
        raise NotImplementedError


class KnownFalsePositiveFilter(FilterRule):
    """Suppress alerts already marked as false positives."""

    def evaluate(self, alert: Alert, context: "FilterContext") -> Optional[TriageAction]:
        if alert.is_known_true_positive is False:
            return TriageAction.AUTO_CLOSE
        return None


class LowConfidenceFilter(FilterRule):
    """Suppress very low confidence alerts from noisy sources."""

    CONFIDENCE_THRESHOLD = 0.15

    def evaluate(self, alert: Alert, context: "FilterContext") -> Optional[TriageAction]:
        if alert.confidence < self.CONFIDENCE_THRESHOLD and alert.severity in (
            AlertSeverity.INFO,
            AlertSeverity.LOW,
        ):
            return TriageAction.SUPPRESS
        return None


class DuplicateFilter(FilterRule):
    """Suppress duplicate alerts (same source IP + rule ID + title within a time window)."""

    WINDOW = timedelta(minutes=30)

    def evaluate(self, alert: Alert, context: "FilterContext") -> Optional[TriageAction]:
        # Only deduplicate when a rule_id is present (meaning it came from a
        # specific detection rule).  This avoids suppressing structurally
        # different alerts that happen to share a source IP.
        if not alert.metadata.rule_id:
            return None

        key = (
            alert.metadata.source_ip,
            alert.metadata.rule_id,
            alert.source,
            alert.title,
        )
        now = datetime.now(timezone.utc)

        for prev_ts, _ in context.recent_alerts.get(key, []):
            if now - prev_ts < self.WINDOW:
                return TriageAction.SUPPRESS

        # Record this alert for future duplicate checks
        if key not in context.recent_alerts:
            context.recent_alerts[key] = []
        context.recent_alerts[key].append((now, None))

        return None


class MaintenanceWindowFilter(FilterRule):
    """Suppress alerts during known maintenance windows."""

    def __init__(self, maintenance_until: Optional[datetime] = None, **kwargs):
        super().__init__(**kwargs)
        self.maintenance_until = maintenance_until

    def evaluate(self, alert: Alert, context: "FilterContext") -> Optional[TriageAction]:
        if self.maintenance_until and datetime.now(timezone.utc) < self.maintenance_until:
            # Only suppress non-critical during maintenance
            if alert.severity not in (AlertSeverity.CRITICAL, AlertSeverity.HIGH):
                return TriageAction.SUPPRESS
        return None


class FilterContext:
    """Mutable state shared across filter evaluations within a batch."""

    def __init__(self):
        self.recent_alerts: dict = {}
        self.suppressed_count: int = 0
        self.auto_closed_count: int = 0


class AlertFilter:
    """Applies a configurable pipeline of filter rules to a batch of alerts."""

    def __init__(self, rules: Optional[list[FilterRule]] = None):
        self.rules: list[FilterRule] = rules or [
            KnownFalsePositiveFilter(name="known_false_positive"),
            LowConfidenceFilter(name="low_confidence"),
            DuplicateFilter(name="duplicates"),
        ]
        self.context = FilterContext()

    def filter_alerts(
        self, alerts: list[Alert]
    ) -> tuple[list[Alert], dict[str, TriageAction]]:
        """Return (kept_alerts, suppressed_map).

        suppressed_map: alert_id -> action taken.
        """
        kept: list[Alert] = []
        suppressed: dict[str, TriageAction] = {}

        for alert in alerts:
            action = self._apply_rules(alert)
            if action is not None:
                suppressed[alert.id] = action
                if action == TriageAction.AUTO_CLOSE:
                    self.context.auto_closed_count += 1
                else:
                    self.context.suppressed_count += 1
            else:
                kept.append(alert)

        return kept, suppressed

    def _apply_rules(self, alert: Alert) -> Optional[TriageAction]:
        for rule in self.rules:
            if not rule.enabled:
                continue
            action = rule.evaluate(alert, self.context)
            if action is not None:
                return action
        return None

    def get_stats(self) -> dict:
        return {
            "suppressed": self.context.suppressed_count,
            "auto_closed": self.context.auto_closed_count,
            "active_rules": [r.name for r in self.rules if r.enabled],
        }
