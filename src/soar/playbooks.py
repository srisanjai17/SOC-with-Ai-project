"""SOAR Playbook Engine — orchestrates automated responses based on threat type.

Playbooks define sequences of actions that execute automatically when
specific conditions are met. The engine evaluates each alert against
playbook triggers and executes the matching playbook.

Predefined playbooks:
  1. Ransomware Response — isolate, block, ticket, notify
  2. Credential Compromise — reset, disable, ticket, notify
  3. Data Exfiltration — block, enrich, ticket, notify
  4. Phishing Response — block domain, notify, ticket
  5. C2 Communication — block IP, enrich, ticket, isolate
  6. Brute Force — block IP, ticket, notify
  7. Insider Threat — review activity, ticket, notify
  8. Malware Detected — quarantine, isolate, ticket
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from src.models import Alert, TriageAction
from .actions import ActionRegistry, ResponseAction, ActionResult
import logging
logger = logging.getLogger(__name__)


@dataclass
class PlaybookAction:
    """A single action within a playbook."""
    action: ResponseAction
    condition: Optional[str] = None  # e.g., "severity == 'critical'"
    params: dict = field(default_factory=dict)
    depends_on: Optional[str] = None  # action_id this depends on
    skip_if_failed: bool = False


@dataclass
class Playbook:
    """A complete playbook definition."""
    id: str
    name: str
    description: str
    triggers: dict  # conditions that activate this playbook
    actions: list[PlaybookAction]
    enabled: bool = True
    priority: int = 0  # higher = executed first


class PlaybookEngine:
    """Evaluates alerts and executes matching playbooks."""

    def __init__(self, action_registry: Optional[ActionRegistry] = None):
        self.registry = action_registry or ActionRegistry(dry_run=True)
        self._playbooks: list[Playbook] = []
        self._execution_history: list[dict] = []
        self._load_default_playbooks()

    def evaluate(self, alert: Alert, action: TriageAction) -> list[dict]:
        """Evaluate an alert against all playbooks and execute matching ones.

        Returns a list of playbook execution results.
        """
        results = []
        action_str = action if isinstance(action, str) else action.value

        for playbook in self._playbooks:
            if not playbook.enabled:
                continue
            if self._matches_trigger(alert, playbook, action_str):
                execution = self._execute_playbook(alert, playbook)
                results.append(execution)

        return results

    def get_all_playbooks(self) -> list[dict]:
        """List all registered playbooks."""
        return [
            {
                "id": pb.id,
                "name": pb.name,
                "description": pb.description,
                "triggers": pb.triggers,
                "actions": [a.action.value for a in pb.actions],
                "enabled": pb.enabled,
                "priority": pb.priority,
            }
            for pb in self._playbooks
        ]

    def get_execution_history(self) -> list[dict]:
        return self._execution_history

    def get_stats(self) -> dict:
        total = len(self._execution_history)
        action_stats = self.registry.get_stats()
        return {
            "total_playbook_executions": total,
            "active_playbooks": sum(1 for pb in self._playbooks if pb.enabled),
            "total_playbooks": len(self._playbooks),
            "action_stats": action_stats,
        }

    #  Internal 

    def _matches_trigger(self, alert: Alert, playbook: Playbook, action_str: str) -> bool:
        """Check if an alert matches a playbook's trigger conditions."""
        triggers = playbook.triggers

        # Check severity
        if "min_severity" in triggers:
            SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
            if SEV_ORDER.get(alert.severity, 0) < SEV_ORDER.get(triggers["min_severity"], 0):
                return False

        # Check action
        if "action" in triggers and action_str != triggers["action"]:
            return False

        # Check category
        if "categories" in triggers and alert.category not in triggers["categories"]:
            return False

        # Check category contains
        if "category_contains" in triggers:
            if not any(kw in alert.category for kw in triggers["category_contains"]):
                return False

        # Check source IP in malicious list
        if "require_malicious_ip" in triggers:
            if triggers["require_malicious_ip"] and not alert.threat_intel_match:
                # Allow through if severity is critical
                if alert.severity != "critical":
                    return False

        # Check confidence threshold
        if "min_confidence" in triggers:
            if alert.confidence < triggers["min_confidence"]:
                return False

        return True

    def _execute_playbook(self, alert: Alert, playbook: Playbook) -> dict:
        """Execute all actions in a playbook."""
        execution = {
            "playbook_id": playbook.id,
            "playbook_name": playbook.name,
            "alert_id": alert.id,
            "alert_title": alert.title[:80],
            "started_at": datetime.now(timezone.utc).isoformat(),
            "actions": [],
            "success": True,
        }

        for pa in playbook.actions:
            # Check condition
            if pa.condition and not self._eval_condition(pa.condition, alert):
                continue

            # Execute action
            result = self.registry.execute(pa.action, alert, pa.params)
            execution["actions"].append(result.to_dict())

            if not result.success and not pa.skip_if_failed:
                execution["success"] = False
                break

        execution["completed_at"] = datetime.now(timezone.utc).isoformat()
        self._execution_history.append(execution)
        return execution

    def _eval_condition(self, condition: str, alert: Alert) -> bool:
        """Simple condition evaluator."""
        try:
            # Simple comparisons
            if "severity ==" in condition:
                sev = condition.split("==")[1].strip().strip("'\"")
                return alert.severity == sev
            if "severity !=" in condition:
                sev = condition.split("!=")[1].strip().strip("'\"")
                return alert.severity != sev
            if "confidence >" in condition:
                val = float(condition.split(">")[1].strip())
                return alert.confidence > val
            if "category ==" in condition:
                cat = condition.split("==")[1].strip().strip("'\"")
                return alert.category == cat
            return True
        except Exception as exc:
            logger.error(f"Error in playbooks: {exc}")
            return True

    #  Default Playbooks 

    def _load_default_playbooks(self):
        """Load predefined playbooks for common threat scenarios."""

        self._playbooks = [
            Playbook(
                id="PB-001",
                name="Ransomware Response",
                description="Immediate containment for ransomware: isolate host, block attacker IP, create P1 ticket, notify SOC lead.",
                triggers={"categories": ["malware"], "min_severity": "high"},
                actions=[
                    PlaybookAction(ResponseAction.ISOLATE_HOST, params={"method": "edr"}),
                    PlaybookAction(ResponseAction.BLOCK_IP),
                    PlaybookAction(ResponseAction.CREATE_TICKET, params={"priority": "P1"}),
                    PlaybookAction(ResponseAction.SEND_NOTIFICATION, params={"channel": "soc-critical"}),
                ],
                priority=10,
            ),
            Playbook(
                id="PB-002",
                name="Credential Compromise",
                description="Response to credential theft: reset passwords, disable account if critical, create ticket.",
                triggers={"categories": ["credential_access"], "min_severity": "high"},
                actions=[
                    PlaybookAction(ResponseAction.RESET_CREDENTIALS),
                    PlaybookAction(ResponseAction.DISABLE_ACCOUNT, condition="severity == 'critical'"),
                    PlaybookAction(ResponseAction.CREATE_TICKET, params={"priority": "P1"}),
                    PlaybookAction(ResponseAction.REVIEW_USER_ACTIVITY),
                    PlaybookAction(ResponseAction.SEND_NOTIFICATION, params={"channel": "soc-critical"}),
                ],
                priority=9,
            ),
            Playbook(
                id="PB-003",
                name="Data Exfiltration",
                description="Block exfil path, enrich IOCs, create ticket for data loss investigation.",
                triggers={"categories": ["data_exfiltration"], "min_severity": "high"},
                actions=[
                    PlaybookAction(ResponseAction.BLOCK_IP),
                    PlaybookAction(ResponseAction.BLOCK_DOMAIN, condition="category == 'data_exfiltration'"),
                    PlaybookAction(ResponseAction.ENRICH_IOC),
                    PlaybookAction(ResponseAction.CREATE_TICKET, params={"priority": "P1"}),
                    PlaybookAction(ResponseAction.SEND_NOTIFICATION, params={"channel": "soc-critical"}),
                ],
                priority=9,
            ),
            Playbook(
                id="PB-004",
                name="Phishing Response",
                description="Block phishing domain, notify affected users, create ticket.",
                triggers={"categories": ["phishing"], "min_severity": "medium"},
                actions=[
                    PlaybookAction(ResponseAction.BLOCK_DOMAIN),
                    PlaybookAction(ResponseAction.ENRICH_IOC),
                    PlaybookAction(ResponseAction.CREATE_TICKET, params={"priority": "P2"}),
                    PlaybookAction(ResponseAction.SEND_NOTIFICATION, params={"channel": "security-alerts"}),
                ],
                priority=7,
            ),
            Playbook(
                id="PB-005",
                name="C2 Communication",
                description="Block C2 infrastructure, isolate compromised host, investigate scope.",
                triggers={"categories": ["command_and_control"], "min_severity": "high"},
                actions=[
                    PlaybookAction(ResponseAction.BLOCK_IP),
                    PlaybookAction(ResponseAction.BLOCK_DOMAIN),
                    PlaybookAction(ResponseAction.ISOLATE_HOST),
                    PlaybookAction(ResponseAction.ENRICH_IOC),
                    PlaybookAction(ResponseAction.CREATE_TICKET, params={"priority": "P1"}),
                ],
                priority=9,
            ),
            Playbook(
                id="PB-006",
                name="Brute Force Response",
                description="Block attacker IP, create ticket for investigation.",
                triggers={"category_contains": ["brute", "credential"], "min_severity": "medium"},
                actions=[
                    PlaybookAction(ResponseAction.BLOCK_IP),
                    PlaybookAction(ResponseAction.CREATE_TICKET, params={"priority": "P2"}),
                    PlaybookAction(ResponseAction.SEND_NOTIFICATION, params={"channel": "security-alerts"}),
                ],
                priority=6,
            ),
            Playbook(
                id="PB-007",
                name="Insider Threat",
                description="Review user activity, create high-priority ticket, notify management.",
                triggers={"categories": ["insider_threat"], "min_severity": "medium"},
                actions=[
                    PlaybookAction(ResponseAction.REVIEW_USER_ACTIVITY),
                    PlaybookAction(ResponseAction.CREATE_TICKET, params={"priority": "P1"}),
                    PlaybookAction(ResponseAction.SEND_NOTIFICATION, params={"channel": "soc-critical"}),
                ],
                priority=8,
            ),
            Playbook(
                id="PB-008",
                name="Malware Detected",
                description="Quarantine file, isolate host, create ticket for malware analysis.",
                triggers={"categories": ["malware"], "min_severity": "medium"},
                actions=[
                    PlaybookAction(ResponseAction.QUARANTINE_FILE),
                    PlaybookAction(ResponseAction.ISOLATE_HOST, condition="severity == 'critical'"),
                    PlaybookAction(ResponseAction.CREATE_TICKET, params={"priority": "P2"}),
                    PlaybookAction(ResponseAction.ENRICH_IOC),
                ],
                priority=7,
            ),
            Playbook(
                id="PB-009",
                name="Lateral Movement",
                description="Map attack path, isolate affected hosts, reset compromised credentials.",
                triggers={"categories": ["lateral_movement"], "min_severity": "high"},
                actions=[
                    PlaybookAction(ResponseAction.ISOLATE_HOST),
                    PlaybookAction(ResponseAction.RESET_CREDENTIALS),
                    PlaybookAction(ResponseAction.BLOCK_IP),
                    PlaybookAction(ResponseAction.CREATE_TICKET, params={"priority": "P1"}),
                    PlaybookAction(ResponseAction.SEND_NOTIFICATION, params={"channel": "soc-critical"}),
                ],
                priority=9,
            ),
            Playbook(
                id="PB-010",
                name="Defense Evasion",
                description="Critical: attacker is hiding tracks. Isolate immediately, preserve evidence.",
                triggers={"categories": ["defense_evasion"], "min_severity": "high"},
                actions=[
                    PlaybookAction(ResponseAction.ISOLATE_HOST),
                    PlaybookAction(ResponseAction.CREATE_TICKET, params={"priority": "P1"}),
                    PlaybookAction(ResponseAction.SEND_NOTIFICATION, params={"channel": "soc-critical"}),
                    PlaybookAction(ResponseAction.REVIEW_USER_ACTIVITY),
                ],
                priority=10,
            ),
        ]

        # Sort by priority (highest first)
        self._playbooks.sort(key=lambda pb: pb.priority, reverse=True)
