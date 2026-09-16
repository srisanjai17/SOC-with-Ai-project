"""ELK Stack adapter — push triaged alerts to Elasticsearch.

Configuration:
  elasticsearch_url: http://localhost:9200
  index_prefix:      ai_triage
  api_key:           optional API key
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


class ELKAdapter(SIEMAdapter):
    """Push triage results to Elasticsearch / ELK stack."""

    def __init__(self, config: Optional[dict] = None):
        config = config or {}
        super().__init__(name="elk", config=config)
        self.url = config.get("elasticsearch_url", "http://localhost:9200")
        self.index_prefix = config.get("index_prefix", "ai_triage")
        self.api_key = config.get("api_key", "")

    def _headers(self) -> dict:
        h = {"Content-Type": "application/json"}
        if self.api_key:
            h["Authorization"] = f"ApiKey {self.api_key}"
        return h

    def connect(self) -> bool:
        try:
            req = urllib.request.Request(
                f"{self.url}/_cluster/health",
                headers=self._headers(),
            )
            resp = urllib.request.urlopen(req, timeout=5)
            data = json.loads(resp.read())
            self._connected = data.get("status") in ("green", "yellow")
            return self._connected
        except Exception as e:
            logger.warning(f"[ELK] Connection failed: {e}")
            self._connected = False
            return False

    def push_alerts(self, results: list[TriageResult], alerts: list[Alert]) -> dict:
        """Bulk-index triaged results into Elasticsearch."""
        payload = WebhookPayload(results, alerts)
        bulk_lines = []

        for entry in payload.to_dict()["results"]:
            action = {"index": {"_index": f"{self.index_prefix}-alerts"}}
            bulk_lines.append(json.dumps(action))
            bulk_lines.append(json.dumps(entry))

        if not bulk_lines:
            return {"adapter": "elk", "indexed": 0, "errors": []}

        bulk_body = "\n".join(bulk_lines) + "\n"
        try:
            req = urllib.request.Request(
                f"{self.url}/_bulk",
                data=bulk_body.encode("utf-8"),
                headers=self._headers(),
                method="POST",
            )
            resp = urllib.request.urlopen(req, timeout=30)
            data = json.loads(resp.read())
            errors = [item for item in data.get("items", []) if item.get("index", {}).get("error")]
            return {
                "adapter": "elk",
                "indexed": len(results) - len(errors),
                "errors": errors[:10],
            }
        except Exception as e:
            logger.error("Unexpected error: %s" % e)
            return {"adapter": "elk", "indexed": 0, "errors": [str(e)]}

    def pull_alerts(self, query: str, limit: int = 100) -> list[Alert]:
        """Search Elasticsearch for alerts matching a query."""
        search_body = {
            "query": {"query_string": {"query": query}},
            "size": limit,
            "sort": [{"@timestamp": {"order": "desc"}}],
        }
        try:
            req = urllib.request.Request(
                f"{self.url}/{self.index_prefix}-*/_search",
                data=json.dumps(search_body).encode("utf-8"),
                headers=self._headers(),
                method="POST",
            )
            resp = urllib.request.urlopen(req, timeout=15)
            data = json.loads(resp.read())
            return self._parse_hits(data)
        except Exception as e:
            logger.error(f"[ELK] Pull failed: {e}")
            return []

    def push_incident(self, group_id: str, results: list[TriageResult], alerts: list[Alert]) -> dict:
        """Index a correlated incident document."""
        payload = WebhookPayload(results, alerts)
        incident_doc = {
            "incident_id": group_id,
            "type": "correlated_incident",
            "alert_count": len(results),
            "highest_score": max(r.priority.composite for r in results) if results else 0,
            "details": payload.to_dict(),
        }
        try:
            req = urllib.request.Request(
                f"{self.url}/{self.index_prefix}-incidents/_doc/{group_id}",
                data=json.dumps(incident_doc).encode("utf-8"),
                headers=self._headers(),
                method="PUT",
            )
            urllib.request.urlopen(req, timeout=10)
            return {"adapter": "elk", "status": "incident_indexed", "group_id": group_id}
        except Exception as e:
            logger.error("Unexpected error: %s" % e)
            return {"adapter": "elk", "status": "error", "error": str(e)}

    def _parse_hits(self, data: dict) -> list[Alert]:
        alerts = []
        for hit in data.get("hits", {}).get("hits", []):
            src = hit.get("_source", {})
            try:
                alerts.append(Alert(
                    title=src.get("title", "ELK alert"),
                    description=src.get("description", ""),
                    source=src.get("source", "siem"),
                    severity=src.get("severity", "medium"),
                    category=src.get("category", "unknown"),
                ))
            except Exception as exc:
                logger.error(f"ELK parse error: {exc}")
                continue
        return alerts

    def health_check(self) -> dict:
        base = super().health_check()
        base.update({
            "url": self.url,
            "index_prefix": self.index_prefix,
        })
        return base
