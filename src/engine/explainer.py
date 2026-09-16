"""Alert Explainer — generates rich, data-driven explanations for triage decisions.

Upgraded version that incorporates the AdaptiveSeverityScorer's context to
produce quantitative, actionable explanations like:

  "This alert is high severity because it matches brute-force login attempts
   and deviates 250% from baseline user activity. The source IP has been
   flagged as suspicious by threat intelligence feeds. Historical data shows
   this category has a 72% true-positive rate in past incidents."
"""

from __future__ import annotations

from typing import Any, Optional

from src.models import (
    Alert,
    AlertExplanation,
    AlertSeverity,
    TriageAction,
    PriorityScore,
)


class AlertExplainer:
    """Generate natural-language explanations for triage results.

    When an adaptive scorer context is provided, produces data-driven
    explanations with specific percentages and behavioral comparisons.
    """

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def explain(
        self,
        alert: Alert,
        score: PriorityScore,
        action: TriageAction,
        adaptive_context: Optional[dict] = None,
    ) -> AlertExplanation:
        """Build a full explanation, optionally enriched by adaptive scorer data.

        Args:
            adaptive_context: dict from AdaptiveSeverityScorer.score() containing
                factors, explanation_context, etc.
        """
        ctx = adaptive_context or {}
        factors = ctx.get("factors", {})
        expl_ctx = ctx.get("explanation_context", {})
        shap = expl_ctx.get("shap", {})

        summary = self._build_summary(alert, score, action, expl_ctx)
        reasoning = self._build_reasoning(alert, score, action, factors, expl_ctx)

        # Append SHAP-style feature attribution narrative
        shap_narrative = shap.get("narrative", "")
        if shap_narrative:
            reasoning += "\n\n" + shap_narrative

        actions = self._build_recommended_actions(alert, action, factors)
        mitre = alert.metadata.mitre_technique or self._infer_mitre(alert)

        # Build enriched SHAP attributions with ensemble, confidence breakdown, and trust
        enriched_shap = dict(shap) if shap else {}
        if expl_ctx.get("confidence_breakdown"):
            enriched_shap["confidence_breakdown"] = expl_ctx["confidence_breakdown"]
        if expl_ctx.get("trust_indicators"):
            enriched_shap["trust_indicators"] = expl_ctx["trust_indicators"]
        if expl_ctx.get("ensemble"):
            enriched_shap["ensemble"] = expl_ctx["ensemble"]

        return AlertExplanation(
            summary=summary,
            reasoning=reasoning,
            recommended_actions=actions,
            mitre_mapping=mitre,
            shap_attributions=enriched_shap if enriched_shap else None,
        )

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------

    def _build_summary(
        self,
        alert: Alert,
        score: PriorityScore,
        action: TriageAction,
        ctx: dict,
    ) -> str:
        severity_label = alert.severity.upper()
        category_label = alert.category.replace("_", " ").title()
        ip_info = ""
        if alert.metadata.source_ip:
            ip_info = f" from {alert.metadata.source_ip}"
        host_info = ""
        if alert.metadata.hostname:
            host_info = f" on {alert.metadata.hostname}"

        # Include key context in the summary line
        behavior_note = ""
        if ctx.get("behavior_label") in ("highly unusual", "moderately unusual"):
            behavior_note = f" [{ctx['behavior_label']}]"

        return (
            f"[{severity_label}] {category_label}{ip_info}{host_info}"
            f"{behavior_note} — priority {score.composite:.1f}/10 -> {action}"
        )

    # ------------------------------------------------------------------
    # Reasoning (data-driven)
    # ------------------------------------------------------------------

    def _build_reasoning(
        self,
        alert: Alert,
        score: PriorityScore,
        action: TriageAction,
        factors: dict,
        ctx: dict,
    ) -> str:
        paragraphs: list[str] = []

        #  Opening statement 
        category_label = alert.category.replace("_", " ")
        cat_pct = factors.get("historical_risk", 0.5)
        paragraphs.append(
            f"This alert is categorized as {category_label} "
            f"with a composite severity score of {score.composite:.1f}/10."
        )

        #  Threat assessment with factor breakdown 
        threat = factors.get("base_severity", score.threat_score)
        threat_pct = round(threat * 100)
        paragraphs.append(
            f"Threat assessment: {self._level_label(threat)} "
            f"(factor score {threat_pct}%). "
            f"The alert was raised by {alert.source} and classified as "
            f"{category_label}. "
            f"{self._threat_detail(alert)}"
        )

        #  IP Reputation 
        ip_label = ctx.get("ip_reputation_label", "unknown")
        ip_factor = factors.get("ip_reputation", 0.5)
        ip_risk_pct = round(ip_factor * 100)
        if alert.metadata.source_ip:
            if ip_label in ("known malicious", "suspicious"):
                paragraphs.append(
                    f"Source IP {alert.metadata.source_ip} is flagged as "
                    f"'{ip_label}' by threat intelligence — "
                    f"risk contribution {ip_risk_pct}%."
                )
            else:
                paragraphs.append(
                    f"Source IP {alert.metadata.source_ip} has "
                    f"'{ip_label}' reputation (risk contribution {ip_risk_pct}%)."
                )

        #  User Behavior Deviation 
        behavior_pct = ctx.get("behavior_deviation_pct")
        behavior_label = ctx.get("behavior_label", "normal")
        bd_factor = factors.get("behavior_deviation", 0.0)
        if alert.metadata.user and bd_factor > 0.1:
            if behavior_pct:
                paragraphs.append(
                    f"User '{alert.metadata.user}' behavior deviates "
                    f"{behavior_pct:.0f}% from their historical baseline — "
                    f"classified as '{behavior_label}'. "
                    f"This elevated behavioral anomaly contributes "
                    f"{round(bd_factor * 100)}% to the severity score."
                )
            else:
                paragraphs.append(
                    f"User '{alert.metadata.user}' behavior is "
                    f"'{behavior_label}' relative to their baseline "
                    f"(anomaly factor {round(bd_factor * 100)}%)."
                )

        #  Anomaly Detection 
        anomaly_factor = factors.get("anomaly_score", 0.0)
        anomaly_label = ctx.get("anomaly_label", "normal")
        if anomaly_factor > 0.3:
            paragraphs.append(
                f"The ML anomaly detector flagged this alert as "
                f"'{anomaly_label}' (anomaly score {round(anomaly_factor * 100)}%). "
                f"This means the alert's feature pattern differs significantly "
                f"from normal operating behavior."
            )

        #  Historical Context 
        hist_factor = factors.get("historical_risk", 0.5)
        hist_pct = round(hist_factor * 100)
        if hist_pct > 60:
            paragraphs.append(
                f"Historical incident data shows that {category_label} alerts "
                f"have a {hist_pct}% association with confirmed incidents. "
                f"This significantly increases the alert's priority."
            )
        elif hist_pct < 30:
            paragraphs.append(
                f"Historical data suggests {category_label} alerts have a "
                f"relatively low ({hist_pct}%) association with confirmed "
                f"incidents, which tempers the overall severity."
            )

        #  Confidence & Asset 
        conf = factors.get("confidence", alert.confidence)
        asset = factors.get("asset_criticality", alert.asset_criticality)
        paragraphs.append(
            f"Detection confidence is {round(conf * 100)}% "
            f"{'(matches a known threat-intel indicator)' if alert.threat_intel_match else '(no threat-intel match)'}. "
            f"Affected asset criticality is {round(asset * 100)}% "
            f"{'— this is a high-value system.' if asset > 0.7 else ''}"
        )

        #  Correlation 
        corr = factors.get("correlation_score", score.correlation_score)
        if corr > 0.3:
            paragraphs.append(
                f"Correlation factor: elevated ({round(corr * 100)}%). "
                f"This alert is linked to other alerts in the same time "
                f"window, suggesting a coordinated attack pattern."
            )

        #  Action Rationale 
        action_text = {
            "escalate": (
                "This alert has been ESCALATED because its composite score "
                "exceeds the critical threshold. Immediate analyst attention "
                "is recommended to contain the potential threat."
            ),
            "investigate": (
                "This alert warrants INVESTIGATION. It carries enough signal "
                "to merit a deeper look but may not require immediate escalation."
            ),
            "monitor": (
                "This alert is being MONITORED. While it carries some risk, "
                "it does not yet require dedicated analyst time."
            ),
            "suppress": (
                "This alert has been SUPPRESSED — it matches noise filter rules "
                "and is unlikely to represent a genuine threat."
            ),
            "auto_close": (
                "This alert was AUTO-CLOSED — it matches a known false-positive "
                "pattern or was previously dismissed by an analyst."
            ),
        }
        action_str = action if isinstance(action, str) else action.value
        paragraphs.append(action_text.get(action_str, ""))

        return "\n\n".join(paragraphs)

    # ------------------------------------------------------------------
    # Recommended actions (context-aware)
    # ------------------------------------------------------------------

    def _build_recommended_actions(
        self,
        alert: Alert,
        action: TriageAction,
        factors: dict,
    ) -> list[str]:
        action_str = action if isinstance(action, str) else action.value
        if action_str in ("suppress", "auto_close"):
            return ["No analyst action required — alert has been handled automatically."]

        actions: list[str] = []

        # IP-specific
        if alert.metadata.source_ip:
            ip_rep = factors.get("ip_reputation", 0.5)
            if ip_rep > 0.5:
                actions.append(
                    f"CRITICAL: Source IP {alert.metadata.source_ip} has "
                    f"malicious reputation. Block at firewall and hunt for "
                    f"all activity from this IP in the last 72 hours."
                )
            else:
                actions.append(
                    f"Enrich {alert.metadata.source_ip} via threat-intel and "
                    f"check for other alerts from this IP in the last 24 hours."
                )

        # User-specific
        if alert.metadata.user:
            bd = factors.get("behavior_deviation", 0.0)
            if bd > 0.5:
                actions.append(
                    f"URGENT: User '{alert.metadata.user}' is exhibiting "
                    f"highly unusual behavior. Verify identity (possible "
                    f"compromise), check recent logins, and consider "
                    f"temporary access suspension."
                )
            else:
                actions.append(
                    f"Verify activity for user '{alert.metadata.user}': "
                    f"check recent login history and permission changes."
                )

        # Host-specific
        if alert.metadata.hostname:
            actions.append(
                f"Inspect host '{alert.metadata.hostname}' for persistence "
                f"mechanisms, running processes, and recent file modifications."
            )

        # File hash
        if alert.metadata.file_hash:
            actions.append(
                f"Look up file hash {alert.metadata.file_hash[:16]}... "
                f"in VirusTotal / MalwareBazaar for detonation results."
            )

        # URL
        if alert.metadata.url:
            actions.append(
                f"Check URL '{alert.metadata.url}' against URLScan or "
                f"PhishTank for reputation."
            )

        # Category-specific
        CATEGORY_ACTIONS = {
            "data_exfiltration": (
                "Review egress network flows for large or unusual outbound "
                "transfers. Check DLP logs and cloud storage access."
            ),
            "credential_access": (
                "Check for credential dump tools (mimikatz, lsass access). "
                "Rotate credentials for all accounts on the affected host."
            ),
            "lateral_movement": (
                "Map all hosts the actor moved between. Isolate compromised "
                "hosts and review authentication logs across the domain."
            ),
            "ransomware": "ISOLATE the affected host immediately. Initiate incident response playbook.",
            "malware": (
                "Quarantine the affected system. Submit samples for analysis. "
                "Check for similar indicators across the enterprise."
            ),
            "phishing": (
                "Check email gateway logs for similar messages. Block the "
                "sender domain and URL. Reset credentials for any users "
                "who clicked the link."
            ),
            "persistence": (
                "Audit scheduled tasks, registry run keys, WMI subscriptions, "
                "and startup folders on the affected host."
            ),
            "command_and_control": (
                "Block the C2 domain/IP at the network boundary. Check for "
                "beaconing patterns and data exfiltration."
            ),
        }
        cat_action = CATEGORY_ACTIONS.get(alert.category)
        if cat_action:
            actions.append(cat_action)

        # MITRE technique-specific
        if alert.metadata.mitre_technique:
            actions.append(
                f"Reference MITRE ATT&CK technique {alert.metadata.mitre_technique} "
                f"for detection rules and mitigation guidance."
            )

        # Escalation
        if action_str == "escalate":
            actions.append(
                "Escalate to the on-call security lead immediately. "
                "This alert scored in the top severity tier."
            )

        return actions

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _threat_detail(self, alert: Alert) -> str:
        """Extra detail based on threat-specific features."""
        if alert.threat_intel_match:
            return "This alert matches a known threat-intel indicator, increasing its confidence significantly."
        if alert.severity in ("critical", "high"):
            return "The high severity classification reflects the potential for significant impact if this threat is real."
        return ""

    def _level_label(self, score: float) -> str:
        if score >= 0.8:
            return "Critical"
        if score >= 0.6:
            return "High"
        if score >= 0.4:
            return "Medium"
        if score >= 0.2:
            return "Low"
        return "Minimal"

    def _infer_mitre(self, alert: Alert) -> Optional[str]:
        CATEGORY_TO_MITRE = {
            "malware": "T1059",
            "phishing": "T1566",
            "lateral_movement": "T1021",
            "data_exfiltration": "T1048",
            "credential_access": "T1003",
            "privilege_escalation": "T1548",
            "initial_access": "T1190",
            "command_and_control": "T1071",
            "defense_evasion": "T1562",
            "discovery": "T1046",
            "collection": "T1005",
            "execution": "T1204",
            "persistence": "T1547",
            "reconnaissance": "T1595",
            "supply_chain": "T1195",
            "insider_threat": "T1078",
            "denial_of_service": "T1498",
        }
        return CATEGORY_TO_MITRE.get(alert.category)
