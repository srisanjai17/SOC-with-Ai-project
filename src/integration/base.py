"""Base SIEM/SOAR adapter — abstract interface for platform integrations.

All platform adapters implement this interface so the triage engine
can push results to any supported tool uniformly.
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, Optional

from src.models import Alert, TriageResult


class SIEMAdapter(ABC):
    """Abstract base class for SIEM/SOAR platform adapters."""

    def __init__(self, name: str, config: Optional[dict] = None):
        self.name = name
        self.config = config or {}
        self._connected = False

    @abstractmethod
    def connect(self) -> bool:
        """Establish connection to the platform. Returns True on success."""
        ...

    @abstractmethod
    def push_alerts(self, results: list[TriageResult], alerts: list[Alert]) -> dict:
        """Push triaged results to the platform. Returns status dict."""
        ...

    @abstractmethod
    def pull_alerts(self, query: str, limit: int = 100) -> list[Alert]:
        """Pull raw alerts from the platform. Returns normalized Alert list."""
        ...

    @abstractmethod
    def push_incident(
        self,
        group_id: str,
        results: list[TriageResult],
        alerts: list[Alert],
    ) -> dict:
        """Create or update an incident/case in the platform."""
        ...

    def health_check(self) -> dict:
        """Check connection health."""
        return {
            "adapter": self.name,
            "connected": self._connected,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }


class WebhookPayload:
    """Standardized webhook payload for pushing triage results."""

    def __init__(
        self,
        results: list[TriageResult],
        alerts: list[Alert],
        alert_map: Optional[dict[str, Alert]] = None,
    ):
        self.results = results
        self.alerts = alerts
        self._alert_map = alert_map or {a.id: a for a in alerts}

    def to_dict(self) -> dict:
        entries = []
        for r in self.results:
            alert = self._alert_map.get(r.alert_id)
            entries.append({
                "alert_id": r.alert_id,
                "composite_score": r.priority.composite,
                "action": r.action,
                "summary": r.explanation.summary,
                "recommended_actions": r.explanation.recommended_actions,
                "mitre_mapping": r.explanation.mitre_mapping,
                "group_id": r.group_id,
                "original_alert": {
                    "title": alert.title if alert else "",
                    "severity": alert.severity if alert else "",
                    "source": alert.source if alert else "",
                    "category": alert.category if alert else "",
                    "source_ip": alert.metadata.source_ip if alert else "",
                    "hostname": alert.metadata.hostname if alert else "",
                } if alert else {},
            })

        # Aggregate stats
        action_counts = {}
        for r in self.results:
            action_counts[r.action] = action_counts.get(r.action, 0) + 1

        return {
            "version": "2.0",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "total_alerts": len(self.alerts),
            "triaged_alerts": len(self.results),
            "action_distribution": action_counts,
            "results": entries,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, default=str)
