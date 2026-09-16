"""Splunk adapter — push triaged alerts via Splunk HTTP Event Collector (HEC).

Configuration:
  splunk_url:     https://your-splunk:8088
  hec_token:      your-hec-token
  index:          security_alerts
  sourcetype:     ai_triage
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


class SplunkAdapter(SIEMAdapter):
    """Push triage results to Splunk via HEC."""

    def __init__(self, config: Optional[dict] = None):
        config = config or {}
        super().__init__(name="splunk", config=config)
        self.url = config.get("splunk_url", "https://localhost:8088")
        self.token = config.get("hec_token", "")
        self.index = config.get("index", "security_alerts")
        self.sourcetype = config.get("sourcetype", "ai_triage")

    def connect(self) -> bool:
        """Verify HEC endpoint is reachable."""
        if not self.token:
            logger.warning("[Splunk] No HEC token configured - using offline mode")
            self._connected = False
            return False
        try:
            req = urllib.request.Request(
                f"{self.url}/services/health/1.0",
                headers={"Authorization": f"Splunk {self.token}"},
            )
            urllib.request.urlopen(req, timeout=5)
            self._connected = True
            return True
        except Exception as e:
            logger.warning(f"[Splunk] Connection failed: {e}")
            self._connected = False
            return False

    def push_alerts(self, results: list[TriageResult], alerts: list[Alert]) -> dict:
        """Push each triaged result as a HEC event."""
        payload = WebhookPayload(results, alerts)
        events_sent = 0
        errors = []

        for entry in payload.to_dict()["results"]:
            event_data = {
                "event": entry,
                "source": "ai-triage-engine",
                "sourcetype": self.sourcetype,
                "index": self.index,
            }
            try:
                req = urllib.request.Request(
                    f"{self.url}/services/collector/event",
                    data=json.dumps(event_data).encode("utf-8"),
                    headers={
                        "Authorization": f"Splunk {self.token}",
                        "Content-Type": "application/json",
                    },
                    method="POST",
                )
                urllib.request.urlopen(req, timeout=10)
                events_sent += 1
            except Exception as e:
                logger.error("Unexpected error: %s" % e)
                errors.append(str(e))

        return {
            "adapter": "splunk",
            "events_sent": events_sent,
            "errors": errors,
            "total_results": len(results),
        }

    def pull_alerts(self, query: str, limit: int = 100) -> list[Alert]:
        """Pull alerts from Splunk via search job."""
        # Splunk search job creation + polling
        search_query = f"search {query} | head {limit}"
        try:
            req = urllib.request.Request(
                f"{self.url}/services/search/jobs/export",
                data=json.dumps({
                    "search": search_query,
                    "output_mode": "json",
                }).encode("utf-8"),
                headers={
                    "Authorization": f"Splunk {self.token}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            resp = urllib.request.urlopen(req, timeout=30)
            data = json.loads(resp.read())
            return self._parse_search_results(data)
        except Exception as e:
            logger.error(f"[Splunk] Pull failed: {e}")
            return []

    def push_incident(self, group_id: str, results: list[TriageResult], alerts: list[Alert]) -> dict:
        """Push as a correlated incident event to Splunk."""
        payload = WebhookPayload(results, alerts)
        incident_data = {
            "event": {
                "incident_id": group_id,
                "type": "correlated_incident",
                "alert_count": len(results),
                "highest_score": max(r.priority.composite for r in results) if results else 0,
                "details": payload.to_dict(),
            },
            "source": "ai-triage-engine",
            "sourcetype": self.sourcetype,
            "index": self.index,
        }
        try:
            req = urllib.request.Request(
                f"{self.url}/services/collector/event",
                data=json.dumps(incident_data).encode("utf-8"),
                headers={
                    "Authorization": f"Splunk {self.token}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            urllib.request.urlopen(req, timeout=10)
            return {"adapter": "splunk", "status": "incident_pushed", "group_id": group_id}
        except Exception as e:
            logger.error("Unexpected error: %s" % e)
            return {"adapter": "splunk", "status": "error", "error": str(e)}

    def _parse_search_results(self, data: dict) -> list[Alert]:
        """Parse Splunk search JSON results into Alert objects."""
        alerts = []
        results = data.get("results", [])
        for row in results:
            try:
                alerts.append(Alert(
                    title=row.get("title", "Splunk alert"),
                    description=row.get("description", ""),
                    source=row.get("source", "siem"),
                    severity=row.get("severity", "medium"),
                    category=row.get("category", "unknown"),
                    source_ip=row.get("source_ip"),
                ))
            except Exception as exc:
                logger.error(f"Splunk parse error: {exc}")
                continue
        return alerts

    def get_splunk_url(self) -> str:
        return self.url

    def health_check(self) -> dict:
        base = super().health_check()
        base.update({
            "url": self.url,
            "index": self.index,
            "token_configured": bool(self.token),
        })
        return base
