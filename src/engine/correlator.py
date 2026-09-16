"""Alert Correlator — groups related alerts into incident clusters.

Correlation rules detect when multiple alerts represent stages of the same
attack kill-chain, allowing analysts to see the full picture at once.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Optional

from src.models import Alert, CorrelatedGroup


def _ensure_aware(dt: datetime) -> datetime:
    """Ensure a datetime is timezone-aware (UTC)."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


class CorrelationRule:
    """Base class for a correlation rule."""

    def __init__(self, name: str):
        self.name = name

    def correlation_key(self, alert: Alert) -> Optional[str]:
        """Return a grouping key if this alert matches, else None."""
        raise NotImplementedError


class SourceIPCorrelation(CorrelationRule):
    """Group alerts sharing the same source IP."""

    def correlation_key(self, alert: Alert) -> Optional[str]:
        if alert.metadata.source_ip:
            return f"src_ip:{alert.metadata.source_ip}"
        return None


class HostCorrelation(CorrelationRule):
    """Group alerts occurring on the same host."""

    def correlation_key(self, alert: Alert) -> Optional[str]:
        if alert.metadata.hostname:
            return f"host:{alert.metadata.hostname}"
        return None


class UserCorrelation(CorrelationRule):
    """Group alerts involving the same user account."""

    def correlation_key(self, alert: Alert) -> Optional[str]:
        if alert.metadata.user:
            return f"user:{alert.metadata.user}"
        return None


class KillChainCorrelation(CorrelationRule):
    """Group alerts that map to successive kill-chain stages."""

    KILL_CHAIN_ORDER = [
        "reconnaissance",
        "initial_access",
        "execution",
        "persistence",
        "privilege_escalation",
        "defense_evasion",
        "credential_access",
        "discovery",
        "lateral_movement",
        "collection",
        "command_and_control",
        "exfiltration",  # maps to data_exfiltration
    ]

    def correlation_key(self, alert: Alert) -> Optional[str]:
        # Kill-chain correlation is more complex — we use the destination IP
        # as a tentative key; the real grouping happens in the aggregator.
        if alert.metadata.destination_ip:
            return f"target:{alert.metadata.destination_ip}"
        return None


class AlertCorrelator:
    """Cluster alerts into correlated groups using multiple rules."""

    def __init__(self, rules: Optional[list[CorrelationRule]] = None):
        self.rules = rules or [
            SourceIPCorrelation(name="source_ip"),
            HostCorrelation(name="host"),
            UserCorrelation(name="user"),
        ]
        self._groups: dict[str, CorrelatedGroup] = {}
        self._group_counter = 0

    def correlate(self, alerts: list[Alert]) -> dict[str, CorrelatedGroup]:
        """Process alerts and return all detected groups keyed by group_id."""
        for alert in alerts:
            self._process_alert(alert)
        return dict(self._groups)

    def _process_alert(self, alert: Alert):
        best_key: Optional[str] = None
        best_rule: Optional[CorrelationRule] = None

        # Find the most specific (first matching) rule
        for rule in self.rules:
            key = rule.correlation_key(alert)
            if key is not None:
                if best_key is None:
                    best_key = key
                    best_rule = rule
                break

        if best_key is None:
            return

        # Find existing group or create one
        group = self._find_or_create_group(best_key, best_rule.name)
        if alert.id not in group.alert_ids:
            group.alert_ids.append(alert.id)
            group.alert_count = len(group.alert_ids)
            group.last_seen = max(_ensure_aware(group.last_seen), _ensure_aware(alert.timestamp))
            group.first_seen = min(_ensure_aware(group.first_seen), _ensure_aware(alert.timestamp))

    def _find_or_create_group(self, key: str, rule_name: str) -> CorrelatedGroup:
        if key in self._groups:
            return self._groups[key]

        self._group_counter += 1
        group = CorrelatedGroup(
            group_id=f"GRP-{self._group_counter:05d}",
            alert_ids=[],
            theme=f"Related alerts ({rule_name})",
        )
        self._groups[key] = group
        return group

    def get_group_for_alert(self, alert_id: str) -> Optional[CorrelatedGroup]:
        """Look up which group (if any) an alert belongs to."""
        for group in self._groups.values():
            if alert_id in group.alert_ids:
                return group
        return None
