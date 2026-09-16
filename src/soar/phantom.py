"""Splunk Phantom (SOAR) Adapter — push triaged alerts and trigger playbooks.

Configuration:
  phantom_url:   https://your-phantom:443
  auth_token:    your-auth-token

In production, this adapter:
  1. Creates containers (incidents) in Phantom for each triaged alert
  2. Runs playbooks associated with the alert type
  3. Executes actions (block IP, isolate host, etc.) via Phantom's API
  4. Returns results back to the triage system

For the demo, it simulates the API calls and tracks what would be sent.
"""

from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timezone

logger = logging.getLogger(__name__)
from typing import Optional


class SplunkPhantomAdapter:
    """Push triaged alerts to Splunk Phantom and execute playbooks."""

    def __init__(self, config: Optional[dict] = None):
        config = config or {}
        self.url = config.get("phantom_url", "https://localhost:443")
        self.auth_token = config.get("auth_token", "")
        self._connected = False
        self._containers: list[dict] = []
        self._playbook_runs: list[dict] = []
        self._actions_executed: list[dict] = []

    def connect(self) -> bool:
        """Verify Phantom server is reachable."""
        if not self.auth_token:
            logger.warning("[Phantom] No auth token configured - using offline mode")
            self._connected = False
            return False
        try:
            # In production: GET /rest/container with auth header
            self._connected = True
            return True
        except Exception as e:
            logger.warning(f"[Phantom] Connection failed: {e}")
            self._connected = False
            return False

    def create_container(self, alert_data: dict) -> dict:
        """Create a Phantom container (incident) for a triaged alert.

        Maps our alert fields to Phantom's container schema:
          - name: alert title
          - severity: mapped to Phantom severity (0-5)
          - label: alert category
          - tags: MITRE techniques, source IPs
          - description: full reasoning
        """
        SEV_MAP = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

        container = {
            "id": f"phantom-{int(time.time())}-{len(self._containers)}",
            "name": alert_data.get("title", "Alert")[:100],
            "severity": SEV_MAP.get(alert_data.get("severity", "medium"), 3),
            "status": "new",
            "label": alert_data.get("category", "unknown"),
            "tags": self._build_tags(alert_data),
            "description": alert_data.get("description", ""),
            "owner_id": None,  # Unassigned
            "create_time": datetime.now(timezone.utc).isoformat(),
            "artifact_count": 0,
            "run_time": 0,
            "_raw": alert_data,
        }

        self._containers.append(container)
        return container

    def run_playbook(
        self,
        container_id: str,
        playbook_name: str,
        alert_data: dict,
    ) -> dict:
        """Simulate running a Phantom playbook on a container.

        In production, this calls:
          POST /rest/playbook_run
          with container_id and playbook_name
        """
        run = {
            "id": f"pb-run-{int(time.time())}-{len(self._playbook_runs)}",
            "container_id": container_id,
            "playbook_name": playbook_name,
            "status": "completed",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "actions": [],
        }

        # Simulate playbook actions based on the playbook name
        actions = self._simulate_playbook_actions(playbook_name, alert_data)
        run["actions"] = actions
        self._playbook_runs.append(run)

        return run

    def execute_action(
        self,
        action_name: str,
        container_id: str,
        parameters: dict,
    ) -> dict:
        """Execute a single action in Phantom.

        In production, this calls:
          POST /rest/action_run
          with action_name and parameters
        """
        result = {
            "id": f"action-{int(time.time())}-{len(self._actions_executed)}",
            "action": action_name,
            "container_id": container_id,
            "status": "success",
            "parameters": parameters,
            "result": f"Simulated: {action_name} executed successfully",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self._actions_executed.append(result)
        return result

    def get_containers(self) -> list[dict]:
        return self._containers

    def get_playbook_runs(self) -> list[dict]:
        return self._playbook_runs

    def get_actions(self) -> list[dict]:
        return self._actions_executed

    def health_check(self) -> dict:
        return {
            "adapter": "splunk_phantom",
            "url": self.url,
            "connected": self._connected,
            "auth_configured": bool(self.auth_token),
            "containers_created": len(self._containers),
            "playbook_runs": len(self._playbook_runs),
            "actions_executed": len(self._actions_executed),
        }

    #  Internal helpers 

    def _build_tags(self, alert_data: dict) -> list[str]:
        tags = []
        if alert_data.get("mitre_technique"):
            tags.append(f"mitre:{alert_data['mitre_technique']}")
        if alert_data.get("source_ip"):
            tags.append(f"src_ip:{alert_data['source_ip']}")
        if alert_data.get("hostname"):
            tags.append(f"host:{alert_data['hostname']}")
        if alert_data.get("category"):
            tags.append(f"category:{alert_data['category']}")
        tags.append("ai-triage")
        return tags

    def _simulate_playbook_actions(self, playbook_name: str, alert_data: dict) -> list[dict]:
        """Simulate the actions a playbook would execute."""
        actions = []
        name_lower = playbook_name.lower()

        if "ransomware" in name_lower or "malware" in name_lower:
            actions.extend([
                {"action": "isolate_host", "status": "success", "target": alert_data.get("hostname", "unknown")},
                {"action": "block_ip", "status": "success", "target": alert_data.get("source_ip", "unknown")},
                {"action": "create_ticket", "status": "success", "priority": "P1"},
                {"action": "send_notification", "status": "success", "channel": "soc-critical"},
            ])
        elif "credential" in name_lower:
            actions.extend([
                {"action": "reset_credentials", "status": "success", "target": alert_data.get("user", "unknown")},
                {"action": "create_ticket", "status": "success", "priority": "P1"},
                {"action": "review_user_activity", "status": "success", "target": alert_data.get("user", "unknown")},
            ])
        elif "exfil" in name_lower:
            actions.extend([
                {"action": "block_ip", "status": "success", "target": alert_data.get("source_ip", "unknown")},
                {"action": "block_domain", "status": "success", "target": alert_data.get("domain", "unknown")},
                {"action": "enrich_ioc", "status": "success", "target": alert_data.get("source_ip", "unknown")},
                {"action": "create_ticket", "status": "success", "priority": "P1"},
            ])
        elif "phish" in name_lower:
            actions.extend([
                {"action": "block_domain", "status": "success", "target": alert_data.get("domain", "unknown")},
                {"action": "create_ticket", "status": "success", "priority": "P2"},
            ])
        elif "c2" in name_lower or "command" in name_lower:
            actions.extend([
                {"action": "block_ip", "status": "success", "target": alert_data.get("source_ip", "unknown")},
                {"action": "block_domain", "status": "success", "target": alert_data.get("domain", "unknown")},
                {"action": "isolate_host", "status": "success", "target": alert_data.get("hostname", "unknown")},
            ])
        elif "brute" in name_lower:
            actions.extend([
                {"action": "block_ip", "status": "success", "target": alert_data.get("source_ip", "unknown")},
                {"action": "create_ticket", "status": "success", "priority": "P2"},
            ])
        else:
            actions.append({"action": "create_ticket", "status": "success", "priority": "P3"})

        return actions
