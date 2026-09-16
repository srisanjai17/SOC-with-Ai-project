"""Webhook Notification Engine — sends alerts to Slack, Teams, PagerDuty on incident events.

Supports:
  - Slack incoming webhooks (Block Kit messages)
  - Microsoft Teams incoming webhooks (Adaptive Cards)
  - PagerDuty Events API v2

Each webhook channel is configured independently and can be enabled/disabled.
Notifications fire on incident lifecycle events: created, escalated, resolved, closed.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Optional
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError
import logging

logger = logging.getLogger(__name__)


class WebhookProvider(str, Enum):
    SLACK = "slack"
    TEAMS = "teams"
    PAGERDUTY = "pagerduty"


class WebhookEvent(str, Enum):
    INCIDENT_CREATED = "incident_created"
    INCIDENT_ESCALATED = "incident_escalated"
    INCIDENT_RESOLVED = "incident_resolved"
    INCIDENT_CLOSED = "incident_closed"
    SLA_BREACHED = "sla_breached"


# Severity -> Emoji mapping
SEVERITY_EMOJI = {
    "P1": ":red_circle:",
    "P2": ":large_orange_circle:",
    "P3": ":yellow_circle:",
    "P4": ":white_circle:",
}

# PagerDuty severity mapping
PD_SEVERITY = {
    "P1": "critical",
    "P2": "error",
    "P3": "warning",
    "P4": "info",
}


@dataclass
class WebhookConfig:
    """Configuration for a single webhook endpoint."""
    id: str
    provider: WebhookProvider
    name: str
    url: str
    enabled: bool = True
    events: list[str] = field(default_factory=lambda: [
        WebhookEvent.INCIDENT_CREATED.value,
        WebhookEvent.INCIDENT_ESCALATED.value,
        WebhookEvent.INCIDENT_RESOLVED.value,
    ])
    # Provider-specific fields
    signing_secret: str = ""  # Slack signing secret for HMAC verification
    routing_key: str = ""     # PagerDuty routing key
    headers: dict = field(default_factory=dict)  # Custom headers
    # Metadata
    created_at: str = ""
    last_triggered_at: str = ""
    last_status: str = ""  # "success" | "failed" | ""
    last_error: str = ""
    trigger_count: int = 0
    failure_count: int = 0

    def to_dict(self, mask_secrets: bool = True) -> dict:
        result = {
            "id": self.id,
            "provider": self.provider.value,
            "name": self.name,
            "url": self.url if not mask_secrets else self._mask_url(),
            "enabled": self.enabled,
            "events": self.events,
            "signing_secret": "***" if (mask_secrets and self.signing_secret) else self.signing_secret,
            "routing_key": self._mask_key() if mask_secrets else self.routing_key,
            "headers": {k: "***" if "key" in k.lower() or "token" in k.lower() or "secret" in k.lower() else v
                        for k, v in self.headers.items()} if mask_secrets else self.headers,
            "created_at": self.created_at,
            "last_triggered_at": self.last_triggered_at,
            "last_status": self.last_status,
            "last_error": self.last_error,
            "trigger_count": self.trigger_count,
            "failure_count": self.failure_count,
        }
        return result

    def _mask_url(self) -> str:
        """Mask URL to show domain only."""
        if not self.url:
            return ""
        try:
            from urllib.parse import urlparse
            parsed = urlparse(self.url)
            return f"{parsed.scheme}://{parsed.netloc}/***"
        except Exception as exc:
            logger.error(f"Error in webhook_engine: {exc}")
            return "***"

    def _mask_key(self) -> str:
        """Mask a key/token to show last 4 chars."""
        if not self.routing_key or len(self.routing_key) < 8:
            return "***" if self.routing_key else ""
        return f"***{self.routing_key[-4:]}"


@dataclass
class WebhookDelivery:
    """Record of a single webhook delivery attempt."""
    id: str
    webhook_id: str
    event: str
    incident_id: str
    status: str  # "success" | "failed"
    status_code: int = 0
    response_body: str = ""
    duration_ms: float = 0.0
    timestamp: str = ""
    payload_preview: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "webhook_id": self.webhook_id,
            "event": self.event,
            "incident_id": self.incident_id,
            "status": self.status,
            "status_code": self.status_code,
            "response_body": self.response_body[:200],
            "duration_ms": round(self.duration_ms, 1),
            "timestamp": self.timestamp,
            "payload_preview": self.payload_preview[:200],
        }


class WebhookFormatter:
    """Formats incident data into provider-specific payloads."""

    @staticmethod
    def format_slack(incident: dict, event: str) -> dict:
        """Format incident for Slack Block Kit message."""
        severity = incident.get("severity", "P3")
        emoji = SEVERITY_EMOJI.get(severity, ":white_circle:")
        status = incident.get("status", "unknown")
        title = incident.get("title", "Unknown Incident")
        incident_id = incident.get("id", "N/A")
        score = incident.get("composite_score", 0)
        source_ip = incident.get("source_ip", "")
        hostname = incident.get("hostname", "")
        playbook = incident.get("playbook_name", "")
        assigned = incident.get("assigned_to", "")
        created = incident.get("created_at", "")
        sla_min = incident.get("sla_minutes", 0)
        steps = incident.get("containment_steps", [])
        completed = sum(1 for s in steps if s.get("status") == "success")
        total = len(steps)

        event_text = {
            WebhookEvent.INCIDENT_CREATED.value: "New Incident Created",
            WebhookEvent.INCIDENT_ESCALATED.value: "Incident Escalated",
            WebhookEvent.INCIDENT_RESOLVED.value: "Incident Resolved",
            WebhookEvent.INCIDENT_CLOSED.value: "Incident Closed",
            WebhookEvent.SLA_BREACHED.value: "SLA Breached",
        }.get(event, "Incident Updated")

        blocks = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": f"{emoji} {event_text}: {title}", "emoji": True},
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Incident ID:*\n{incident_id}"},
                    {"type": "mrkdwn", "text": f"*Severity:*\n{severity}"},
                    {"type": "mrkdwn", "text": f"*Status:*\n{status.upper()}"},
                    {"type": "mrkdwn", "text": f"*AI Score:*\n{score:.1f}/10"},
                ],
            },
        ]

        # Add enrichment fields
        fields = []
        if source_ip:
            fields.append({"type": "mrkdwn", "text": f"*Source IP:*\n{source_ip}"})
        if hostname:
            fields.append({"type": "mrkdwn", "text": f"*Host:*\n{hostname}"})
        if playbook:
            fields.append({"type": "mrkdwn", "text": f"*Playbook:*\n{playbook}"})
        if assigned:
            fields.append({"type": "mrkdwn", "text": f"*Assigned To:*\n{assigned}"})
        if fields:
            blocks.append({"type": "section", "fields": fields})

        # Containment progress
        if total > 0:
            progress = f"{completed}/{total} steps"
            blocks.append({
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*Containment Progress:* {progress}"},
            })

        # SLA info
        if sla_min > 0:
            blocks.append({
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": f"SLA: {sla_min:.0f} min | Created: {created}"}],
            })

        # Divider
        blocks.append({"type": "divider"})

        return {"blocks": blocks, "text": f"{event_text}: {title} ({severity})"}

    @staticmethod
    def format_teams(incident: dict, event: str) -> dict:
        """Format incident for Microsoft Teams Adaptive Card."""
        severity = incident.get("severity", "P3")
        status = incident.get("status", "unknown")
        title = incident.get("title", "Unknown Incident")
        incident_id = incident.get("id", "N/A")
        score = incident.get("composite_score", 0)
        source_ip = incident.get("source_ip", "")
        hostname = incident.get("hostname", "")
        assigned = incident.get("assigned_to", "")

        event_text = {
            WebhookEvent.INCIDENT_CREATED.value: "New Incident",
            WebhookEvent.INCIDENT_ESCALATED.value: "Incident Escalated",
            WebhookEvent.INCIDENT_RESOLVED.value: "Incident Resolved",
            WebhookEvent.INCIDENT_CLOSED.value: "Incident Closed",
            WebhookEvent.SLA_BREACHED.value: "SLA Breached",
        }.get(event, "Incident Updated")

        theme_color = {
            "P1": "FF0000",
            "P2": "FF8C00",
            "P3": "FFD700",
            "P4": "90EE90",
        }.get(severity, "808080")

        facts = [
            {"name": "Incident ID", "value": incident_id},
            {"name": "Severity", "value": severity},
            {"name": "Status", "value": status.upper()},
            {"name": "AI Score", "value": f"{score:.1f}/10"},
        ]
        if source_ip:
            facts.append({"name": "Source IP", "value": source_ip})
        if hostname:
            facts.append({"name": "Host", "value": hostname})
        if assigned:
            facts.append({"name": "Assigned To", "value": assigned})

        card = {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": theme_color,
            "summary": f"{event_text}: {title}",
            "sections": [{
                "activityTitle": f"{event_text}: {title}",
                "facts": facts,
                "markdown": True,
            }],
        }

        return card

    @staticmethod
    def format_pagerduty(incident: dict, event: str, routing_key: str) -> dict:
        """Format incident for PagerDuty Events API v2."""
        severity = incident.get("severity", "P3")
        title = incident.get("title", "Unknown Incident")
        incident_id = incident.get("id", "N/A")

        pd_event = {
            WebhookEvent.INCIDENT_CREATED.value: "trigger",
            WebhookEvent.INCIDENT_ESCALATED.value: "trigger",
            WebhookEvent.INCIDENT_RESOLVED.value: "resolve",
            WebhookEvent.INCIDENT_CLOSED.value: "resolve",
            WebhookEvent.SLA_BREACHED.value: "trigger",
        }.get(event, "trigger")

        payload = {
            "routing_key": routing_key,
            "event_action": pd_event,
            "dedup_key": incident_id,
            "payload": {
                "summary": f"[{severity}] {title}",
                "source": "SOC-AI-Triage",
                "severity": PD_SEVERITY.get(severity, "info"),
                "component": incident.get("category", "security"),
                "group": incident.get("playbook_name", "default"),
                "class": "security_incident",
                "custom_details": {
                    "incident_id": incident_id,
                    "composite_score": incident.get("composite_score", 0),
                    "source_ip": incident.get("source_ip", ""),
                    "hostname": incident.get("hostname", ""),
                    "assigned_to": incident.get("assigned_to", ""),
                    "mitre_technique": incident.get("mitre_technique", ""),
                },
            },
        }

        return payload


class WebhookEngine:
    """Manages webhook configurations, formats payloads, and delivers notifications.

    Integrates with the IncidentPlaybookEngine to fire on incident lifecycle events.
    """

    def __init__(self, dry_run: bool = False):
        self._webhooks: dict[str, WebhookConfig] = {}
        self._delivery_log: list[WebhookDelivery] = []
        self._dry_run = dry_run
        self._formatter = WebhookFormatter()
        self._counter = 0
        self._stats = {
            "total_deliveries": 0,
            "successful": 0,
            "failed": 0,
            "by_provider": {},
            "by_event": {},
        }

    #  Configuration 

    def add_webhook(
        self,
        name: str,
        provider: WebhookProvider,
        url: str,
        events: Optional[list[str]] = None,
        signing_secret: str = "",
        routing_key: str = "",
        headers: Optional[dict] = None,
    ) -> WebhookConfig:
        """Register a new webhook endpoint."""
        self._counter += 1
        webhook_id = f"wh-{self._counter:04d}"

        webhook = WebhookConfig(
            id=webhook_id,
            provider=provider,
            name=name,
            url=url,
            enabled=True,
            events=events or [
                WebhookEvent.INCIDENT_CREATED.value,
                WebhookEvent.INCIDENT_ESCALATED.value,
                WebhookEvent.INCIDENT_RESOLVED.value,
            ],
            signing_secret=signing_secret,
            routing_key=routing_key,
            headers=headers or {},
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        self._webhooks[webhook_id] = webhook
        return webhook

    def update_webhook(self, webhook_id: str, updates: dict) -> Optional[WebhookConfig]:
        """Update a webhook configuration."""
        webhook = self._webhooks.get(webhook_id)
        if not webhook:
            return None

        for key, value in updates.items():
            if hasattr(webhook, key):
                setattr(webhook, key, value)

        return webhook

    def remove_webhook(self, webhook_id: str) -> bool:
        """Remove a webhook."""
        if webhook_id in self._webhooks:
            del self._webhooks[webhook_id]
            return True
        return False

    def enable_webhook(self, webhook_id: str) -> bool:
        webhook = self._webhooks.get(webhook_id)
        if webhook:
            webhook.enabled = True
            return True
        return False

    def disable_webhook(self, webhook_id: str) -> bool:
        webhook = self._webhooks.get(webhook_id)
        if webhook:
            webhook.enabled = False
            return True
        return False

    def get_webhook(self, webhook_id: str) -> Optional[dict]:
        webhook = self._webhooks.get(webhook_id)
        return webhook.to_dict(mask_secrets=True) if webhook else None

    def get_all_webhooks(self) -> list[dict]:
        return [w.to_dict(mask_secrets=True) for w in self._webhooks.values()]

    #  Notification Dispatch 

    def notify(self, event: WebhookEvent, incident: dict) -> list[WebhookDelivery]:
        """Send notifications for an incident event to all matching webhooks.

        Returns a list of delivery records.
        """
        deliveries = []

        for webhook in self._webhooks.values():
            if not webhook.enabled:
                continue
            if event.value not in webhook.events:
                continue

            delivery = self._deliver(webhook, event, incident)
            deliveries.append(delivery)

            # Update webhook stats
            webhook.last_triggered_at = datetime.now(timezone.utc).isoformat()
            webhook.trigger_count += 1
            if delivery.status == "success":
                webhook.last_status = "success"
                webhook.last_error = ""
            else:
                webhook.last_status = "failed"
                webhook.last_error = delivery.response_body[:200]
                webhook.failure_count += 1

            # Update global stats
            self._stats["total_deliveries"] += 1
            if delivery.status == "success":
                self._stats["successful"] += 1
            else:
                self._stats["failed"] += 1

            prov = webhook.provider.value
            self._stats["by_provider"][prov] = self._stats["by_provider"].get(prov, 0) + 1
            self._stats["by_event"][event.value] = self._stats["by_event"].get(event.value, 0) + 1

        self._delivery_log.extend(deliveries)
        # Keep last 500 deliveries
        if len(self._delivery_log) > 500:
            self._delivery_log = self._delivery_log[-500:]

        return deliveries

    def _deliver(self, webhook: WebhookConfig, event: WebhookEvent, incident: dict) -> WebhookDelivery:
        """Deliver a single webhook notification."""
        self._counter += 1
        delivery_id = f"del-{self._counter:06d}"
        t0 = time.time()

        # Format payload based on provider
        if webhook.provider == WebhookProvider.SLACK:
            payload = self._formatter.format_slack(incident, event.value)
        elif webhook.provider == WebhookProvider.TEAMS:
            payload = self._formatter.format_teams(incident, event.value)
        elif webhook.provider == WebhookProvider.PAGERDUTY:
            payload = self._formatter.format_pagerduty(incident, event.value, webhook.routing_key)
        else:
            payload = {"event": event.value, "incident": incident}

        payload_str = json.dumps(payload, default=str)

        # Dry run mode
        if self._dry_run:
            return WebhookDelivery(
                id=delivery_id,
                webhook_id=webhook.id,
                event=event.value,
                incident_id=incident.get("id", ""),
                status="success",
                status_code=200,
                response_body="[DRY RUN] Would deliver",
                duration_ms=0,
                timestamp=datetime.now(timezone.utc).isoformat(),
                payload_preview=payload_str[:200],
            )

        # Real HTTP delivery
        try:
            headers = {"Content-Type": "application/json"}
            headers.update(webhook.headers)

            # Add PagerDuty routing header
            if webhook.provider == WebhookProvider.PAGERDUTY:
                headers["Content-Type"] = "application/json"

            # Add Slack signing if configured
            if webhook.signing_secret and webhook.provider == WebhookProvider.SLACK:
                timestamp = str(int(time.time()))
                sign_body = f"v0:{timestamp}:{payload_str}"
                signature = "v0=" + hmac.new(
                    webhook.signing_secret.encode(),
                    sign_body.encode(),
                    hashlib.sha256,
                ).hexdigest()
                headers["X-Slack-Signature"] = signature
                headers["X-Slack-Request-Timestamp"] = timestamp

            req = Request(
                url=webhook.url,
                data=payload_str.encode("utf-8"),
                headers=headers,
                method="POST",
            )

            with urlopen(req, timeout=10) as resp:
                resp_body = resp.read().decode("utf-8", errors="replace")
                duration = (time.time() - t0) * 1000

                return WebhookDelivery(
                    id=delivery_id,
                    webhook_id=webhook.id,
                    event=event.value,
                    incident_id=incident.get("id", ""),
                    status="success",
                    status_code=resp.status,
                    response_body=resp_body[:500],
                    duration_ms=duration,
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    payload_preview=payload_str[:200],
                )

        except HTTPError as e:
            logger.error("Unexpected error: %s" % e)
            duration = (time.time() - t0) * 1000
            resp_body = ""
            try:
                resp_body = e.read().decode("utf-8", errors="replace")
            except OSError as exc:
                logger.error("Unexpected error: %s" % exc)
            return WebhookDelivery(
                id=delivery_id,
                webhook_id=webhook.id,
                event=event.value,
                incident_id=incident.get("id", ""),
                status="failed",
                status_code=e.code,
                response_body=resp_body[:500],
                duration_ms=duration,
                timestamp=datetime.now(timezone.utc).isoformat(),
                payload_preview=payload_str[:200],
            )

        except (URLError, OSError, TimeoutError) as e:
            logger.error("Unexpected error: %s" % e)
            duration = (time.time() - t0) * 1000
            return WebhookDelivery(
                id=delivery_id,
                webhook_id=webhook.id,
                event=event.value,
                incident_id=incident.get("id", ""),
                status="failed",
                status_code=0,
                response_body=str(e),
                duration_ms=duration,
                timestamp=datetime.now(timezone.utc).isoformat(),
                payload_preview=payload_str[:200],
            )

    #  Test Delivery 

    def test_webhook(self, webhook_id: str) -> dict:
        """Send a test notification to verify webhook connectivity."""
        webhook = self._webhooks.get(webhook_id)
        if not webhook:
            return {"error": "Webhook not found"}

        test_incident = {
            "id": "INC-TEST-001",
            "title": "Test Alert from SOC AI Triage",
            "description": "This is a test notification to verify webhook connectivity.",
            "severity": "P3",
            "status": "open",
            "composite_score": 5.0,
            "category": "test",
            "source_ip": "192.168.1.100",
            "hostname": "test-host",
            "user": "test-user",
            "mitre_technique": "",
            "playbook_name": "Test Playbook",
            "assigned_to": "SOC Tier 1",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "sla_minutes": 240,
            "containment_steps": [],
        }

        delivery = self._deliver(webhook, WebhookEvent.INCIDENT_CREATED, test_incident)
        webhook.trigger_count += 1
        webhook.last_triggered_at = datetime.now(timezone.utc).isoformat()

        return {
            "webhook_id": webhook_id,
            "delivery": delivery.to_dict(),
            "status": delivery.status,
        }

    #  Query & Metrics 

    def get_delivery_log(self, limit: int = 20) -> list[dict]:
        """Get recent webhook delivery log."""
        entries = self._delivery_log[-limit:]
        return [d.to_dict() for d in reversed(entries)]

    def get_stats(self) -> dict:
        """Get overall webhook statistics."""
        return {
            **self._stats,
            "active_webhooks": sum(1 for w in self._webhooks.values() if w.enabled),
            "total_webhooks": len(self._webhooks),
        }

    def get_provider_status(self) -> dict:
        """Get status of each provider."""
        status = {}
        for webhook in self._webhooks.values():
            prov = webhook.provider.value
            if prov not in status:
                status[prov] = {
                    "webhook_count": 0,
                    "active": 0,
                    "total_triggers": 0,
                    "total_failures": 0,
                }
            status[prov]["webhook_count"] += 1
            if webhook.enabled:
                status[prov]["active"] += 1
            status[prov]["total_triggers"] += webhook.trigger_count
            status[prov]["total_failures"] += webhook.failure_count
        return status
