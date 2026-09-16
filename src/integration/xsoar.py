"""Cortex XSOAR adapter — push triaged results as XSOAR incidents.

Configuration:
  xsoar_url:      https://your-xsoar:443
  api_key:        your-api-key
  incident_type:  AI Triage Alert
"""

from __future__ import annotations

import json
import logging
import urllib.request
import urllib.error
from typing import Optional

logger = logging.getLogger(__name__)

from src.models import Alert, TriageResult

from .base import SIEMAdapter, WebhookPayload


class CortexXSOARAdapter(SIEMAdapter):
    """Push triage results to Cortex XSOAR as incidents."""

    SEVERITY_MAP = {
        "critical": 4,
        "high": 3,
        "medium": 2,
        "low": 1,
        "info": 0,
    }

    def __init__(self, config: Optional[dict] = None):
        config = config or {}
        super().__init__(name="xsoar", config=config)
        self.url = config.get("xsoar_url", "https://localhost:443")
        self.api_key = config.get("api_key", "")
        self.incident_type = config.get("incident_type", "AI Triage Alert")

    def _headers(self) -> dict:
        return {
            "Content-Type": "application/json",
            "Authorization": self.api_key,
        }

    def connect(self) -> bool:
        if not self.api_key:
            logger.warning("[XSOAR] No API key configured - using offline mode")
            self._connected = False
            return False
        try:
            req = urllib.request.Request(
                f"{self.url}/api/v1/health",
                headers=self._headers(),
            )
            urllib.request.urlopen(req, timeout=5)
            self._connected = True
            return True
        except Exception as e:
            logger.warning(f"[XSOAR] Connection failed: {e}")
            self._connected = False
            return False

    def push_alerts(self, results: list[TriageResult], alerts: list[Alert]) -> dict:
        """Create XSOAR incidents from triaged results."""
        alert_map = {a.id: a for a in alerts}
        created = 0
        errors = []

        for r in results:
            alert = alert_map.get(r.alert_id)
            if not alert:
                continue
            try:
                incident = self._build_incident(r, alert)
                req = urllib.request.Request(
                    f"{self.url}/api/v1/incidents",
                    data=json.dumps(incident).encode("utf-8"),
                    headers=self._headers(),
                    method="POST",
                )
                urllib.request.urlopen(req, timeout=10)
                created += 1
            except Exception as e:
                logger.error("Unexpected error: %s" % e)
                errors.append(str(e))

        return {
            "adapter": "xsoar",
            "incidents_created": created,
            "errors": errors[:10],
        }

    def push_incident(self, group_id: str, results: list[TriageResult], alerts: list[Alert]) -> dict:
        """Create a single correlated XSOAR incident for a group."""
        alert_map = {a.id: a for a in alerts}
        # Build a master incident from the highest-scored result
        top = max(results, key=lambda r: r.priority.composite) if results else None
        if not top:
            return {"adapter": "xsoar", "status": "no_results"}

        top_alert = alert_map.get(top.alert_id)
        try:
            incident = self._build_incident(top, top_alert, group_id=group_id)
            incident["CustomFields"]["group_id"] = group_id
            incident["CustomFields"]["related_alert_count"] = len(results)

            # Add all related alerts as notes
            notes = []
            for r in results:
                a = alert_map.get(r.alert_id)
                if a:
                    notes.append(
                        f"- [{r.priority.composite:.1f}/10] {a.title} "
                        f"({r.action})"
                    )
            incident["Note"] = (
                f"AI Triage Engine correlated {len(results)} alerts into "
                f"incident {group_id}:\n\n" + "\n".join(notes)
            )

            req = urllib.request.Request(
                f"{self.url}/api/v1/incidents",
                data=json.dumps(incident).encode("utf-8"),
                headers=self._headers(),
                method="POST",
            )
            urllib.request.urlopen(req, timeout=10)
            return {"adapter": "xsoar", "status": "incident_created", "group_id": group_id}
        except Exception as e:
            logger.error("Unexpected error: %s" % e)
            return {"adapter": "xsoar", "status": "error", "error": str(e)}

    def pull_alerts(self, query: str, limit: int = 100) -> list[Alert]:
        """Pull alerts from XSOAR using a query string."""
        try:
            req = urllib.request.Request(
                f"{self.url}/api/v1/incidents?query={query}&page=0&size={limit}",
                headers=self._headers(),
            )
            resp = urllib.request.urlopen(req, timeout=15)
            data = json.loads(resp.read())
            return self._parse_incidents(data)
        except Exception as e:
            logger.error(f"[XSOAR] Pull failed: {e}")
            return []

    def _build_incident(self, result: TriageResult, alert: Optional[Alert], group_id: str = None) -> dict:
        severity_num = 2
        if alert:
            severity_num = self.SEVERITY_MAP.get(alert.severity, 2)

        return {
            "type": self.incident_type,
            "name": f"[{result.action.upper()}] {alert.title if alert else result.alert_id}",
            "severity": severity_num,
            "description": result.explanation.summary,
            "CustomFields": {
                "ai_composite_score": result.priority.composite,
                "ai_action": result.action,
                "ai_mitre_mapping": result.explanation.mitre_mapping,
                "source_ip": alert.metadata.source_ip if alert else "",
                "hostname": alert.metadata.hostname if alert else "",
                "group_id": group_id or "",
            },
            "Note": "\n".join(result.explanation.recommended_actions),
        }

    def _parse_incidents(self, data: dict) -> list[Alert]:
        alerts = []
        for inc in data.get("data", []):
            try:
                alerts.append(Alert(
                    title=inc.get("name", "XSOAR alert"),
                    description=inc.get("description", ""),
                    source="xsoar",
                    severity={4: "critical", 3: "high", 2: "medium", 1: "low"}.get(
                        inc.get("severity", 2), "medium"
                    ),
                    category="unknown",
                ))
            except Exception as exc:
                logger.error(f"XSOAR parse error: {exc}")
                continue
        return alerts

    def health_check(self) -> dict:
        base = super().health_check()
        base.update({
            "url": self.url,
            "incident_type": self.incident_type,
            "api_key_configured": bool(self.api_key),
        })
        return base
