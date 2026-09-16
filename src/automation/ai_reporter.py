"""Generative AI Incident Reporter — creates narrative reports with AI-generated insights.

Produces leadership-ready reports including:
- Executive briefing (1 paragraph for C-suite)
- Threat landscape narrative
- Automation impact analysis
- Risk assessment with recommendations
- Compliance-ready evidence sections

All content is algorithmically generated (no external LLM dependency)
using template-based natural language generation with data-driven specifics.
"""

from __future__ import annotations

from datetime import datetime, timezone
from collections import defaultdict
from typing import Optional


class GenerativeAIReporter:
    """Generate narrative incident reports from triage data."""

    def generate_executive_briefing(self, data: dict) -> dict:
        """Generate a complete executive briefing package."""
        triage = data.get("triage", {})
        automation = data.get("automation", {})
        trust = data.get("trust", {})
        feedback = data.get("feedback", {})

        total = triage.get("total_received", 0)
        kept = triage.get("after_filter", 0)
        suppressed = total - kept
        suppress_pct = (suppressed / max(total, 1)) * 100

        actions = triage.get("actions", {})
        escalated = actions.get("escalate", 0)
        investigate = actions.get("investigate", 0)
        monitor = actions.get("monitor", 0)

        auto_events = automation.get("total_events", 0)
        time_saved_hrs = automation.get("total_time_saved_hours", 0)
        cost_saved = automation.get("estimated_cost_saved", 0)

        trust_score = trust.get("trust_score", 0)
        agreement = trust.get("recent_agreement_rate", 0)

        #  Narrative Generation 
        narrative = self._build_narrative(
            total, kept, suppressed, suppress_pct,
            escalated, investigate, monitor,
            auto_events, time_saved_hrs, cost_saved,
            trust_score, agreement, data,
        )

        #  Key Findings 
        findings = self._build_findings(data)

        #  Risk Assessment 
        risk = self._build_risk_assessment(data)

        #  Recommendations 
        recs = self._build_recommendations(data)

        #  ROI Summary 
        roi = self._build_roi_summary(data)

        return {
            "title": "AI-Powered SOC Triage — Executive Briefing",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "period": self._time_period_label(),
            "narrative": narrative,
            "key_findings": findings,
            "risk_assessment": risk,
            "recommendations": recs,
            "roi_summary": roi,
            "metrics_snapshot": {
                "alerts_received": total,
                "alerts_after_filter": kept,
                "noise_suppressed_pct": round(suppress_pct, 1),
                "escalated": escalated,
                "automated_actions": auto_events,
                "time_saved_hours": round(time_saved_hrs, 1),
                "cost_saved_usd": round(cost_saved, 2),
                "trust_score": round(trust_score, 1),
                "analyst_agreement_pct": round(agreement * 100, 1),
            },
        }

    def generate_markdown_report(self, briefing: dict) -> str:
        """Convert briefing to markdown format."""
        lines = [
            f"# {briefing['title']}",
            f"*Generated: {briefing['generated_at']}*",
            f"*Period: {briefing['period']}*",
            "",
            "---",
            "",
            "## Executive Summary",
            "",
            briefing["narrative"],
            "",
            "---",
            "",
            "## Key Findings",
            "",
        ]

        for f in briefing["key_findings"]:
            severity_icon = {"critical": "", "high": "", "medium": "", "low": ""}.get(f["severity"], "")
            lines.append(f"- {severity_icon} **{f['title']}**: {f['detail']}")

        lines.extend(["", "---", "", "## Risk Assessment", ""])
        for r in briefing["risk_assessment"]:
            lines.append(f"- **{r['category']}**: {r['assessment']} ({r['level']})")

        lines.extend(["", "---", "", "## Recommendations", ""])
        for i, rec in enumerate(briefing["recommendations"], 1):
            priority = {"high": "", "medium": "", "low": ""}.get(rec.get("priority", "medium"), "")
            lines.append(f"{i}. {priority} {rec['action']}")
            if rec.get("detail"):
                lines.append(f"   - {rec['detail']}")

        lines.extend(["", "---", "", "## ROI Summary", ""])
        roi = briefing["roi_summary"]
        lines.append(f"| Metric | Value |")
        lines.append(f"|--------|-------|")
        for k, v in roi.items():
            label = k.replace("_", " ").title()
            lines.append(f"| {label} | {v} |")

        return "\n".join(lines)

    #  Narrative Builders 

    def _build_narrative(self, total, kept, suppressed, suppress_pct,
                         escalated, investigate, monitor,
                         auto_events, time_saved, cost_saved,
                         trust_score, agreement, data) -> str:
        parts = []

        # Opening
        parts.append(
            f"During this monitoring period, the AI-powered SOC triage system "
            f"processed **{total:,} security alerts** across all integrated data sources."
        )

        # Filtering impact
        if suppressed > 0:
            parts.append(
                f"Intelligent filtering automatically suppressed **{suppressed:,} alerts "
                f"({suppress_pct:.1f}%)** as noise — including routine scans, known false "
                f"positives, and low-confidence detections — reducing the analyst workload "
                f"from {total:,} to **{kept:,} actionable alerts**."
            )

        # Action distribution
        if escalated > 0:
            parts.append(
                f"Of the actionable alerts, **{escalated} were escalated** as critical "
                f"requiring immediate analyst attention, **{investigate} were flagged** "
                f"for investigation, and **{monitor} were queued** for monitoring."
            )

        # Automation impact
        if auto_events > 0:
            parts.append(
                f"The SOAR orchestration engine executed **{auto_events} automated "
                f"containment actions** — including IP blocks, host isolations, credential "
                f"resets, and IOC enrichment — saving an estimated **{time_saved:.1f} analyst "
                f"hours** (${cost_saved:,.0f} in labor costs at $85/hr)."
            )

        # AI trust
        if trust_score > 0:
            trust_level = "high" if trust_score >= 80 else "moderate" if trust_score >= 60 else "developing"
            parts.append(
                f"The AI system's Trust Score stands at **{trust_score:.0f}/100** "
                f"({trust_level}), with a **{agreement*100:.0f}% analyst agreement rate** "
                f"on prioritization decisions. The system continues to learn from analyst "
                f"feedback, improving accuracy over time."
            )

        # Closing insight
        parts.append(
            f"This represents a **{kept/max(total,1)*100:.0f}% reduction** in analyst "
            f"alert volume, allowing the team to focus on genuine threats rather than "
            f"false positive noise."
        )

        return " ".join(parts)

    def _build_findings(self, data: dict) -> list[dict]:
        findings = []
        triage = data.get("triage", {})
        actions = triage.get("actions", {})
        total = triage.get("total_received", 0)

        # Critical alerts
        escalated = actions.get("escalate", 0)
        if escalated > 0:
            findings.append({
                "severity": "critical",
                "title": f"{escalated} Critical Alerts Require Immediate Action",
                "detail": f"{escalated} alerts scored above the critical threshold and "
                          f"were automatically escalated for immediate analyst review.",
            })

        # Automation effectiveness
        auto = data.get("automation", {})
        success_rate = auto.get("success_rate", 0)
        if success_rate > 0.8:
            findings.append({
                "severity": "high",
                "title": f"Automation Achieved {success_rate*100:.0f}% Success Rate",
                "detail": f"Of {auto.get('total_events', 0)} automated actions, "
                          f"{auto.get('successful_actions', 0)} completed successfully.",
            })

        # Suppression rate
        suppressed = total - triage.get("after_filter", total)
        if suppressed > 0:
            suppress_pct = suppressed / max(total, 1) * 100
            findings.append({
                "severity": "medium",
                "title": f"{suppress_pct:.0f}% of Alerts Were Noise",
                "detail": f"{suppressed:,} alerts were automatically filtered as false "
                          f"positives, duplicate detections, or low-confidence signals.",
            })

        # Trust score
        trust = data.get("trust", {})
        trust_score = trust.get("trust_score", 0)
        if trust_score > 60:
            findings.append({
                "severity": "low",
                "title": f"AI Trust Score: {trust_score:.0f}/100",
                "detail": f"The AI system has achieved a {trust_score:.0f}/100 trust "
                          f"score based on analyst agreement and explanation quality.",
            })
        elif trust_score > 0:
            findings.append({
                "severity": "medium",
                "title": f"AI Trust Score Developing: {trust_score:.0f}/100",
                "detail": f"The AI system's trust score is still developing. "
                          f"More analyst feedback is needed to improve reliability.",
            })

        return findings

    def _build_risk_assessment(self, data: dict) -> list[dict]:
        risks = []
        triage = data.get("triage", {})
        actions = triage.get("actions", {})
        total = triage.get("total_received", 0)

        escalated = actions.get("escalate", 0)
        investigate = actions.get("investigate", 0)

        if escalated > 0:
            risks.append({
                "category": "Active Threats",
                "level": "HIGH",
                "assessment": f"{escalated} escalated alerts indicate potential active "
                              f"threats requiring immediate containment and investigation.",
            })

        if investigate > total * 0.3:
            risks.append({
                "category": "Alert Volume",
                "level": "MEDIUM",
                "assessment": f"{investigate} alerts flagged for investigation represents "
                              f"a significant workload. Consider tuning detection rules.",
            })

        trust = data.get("trust", {})
        if trust.get("trust_score", 0) < 50 and trust.get("total_feedback", 0) > 10:
            risks.append({
                "category": "AI Reliability",
                "level": "MEDIUM",
                "assessment": "AI trust score is below 50. Analysts should verify "
                              "AI decisions before taking automated containment actions.",
            })

        if not risks:
            risks.append({
                "category": "Overall",
                "level": "LOW",
                "assessment": "No significant risks identified. System operating normally.",
            })

        return risks

    def _build_recommendations(self, data: dict) -> list[dict]:
        recs = []
        triage = data.get("triage", {})
        actions = triage.get("actions", {})
        total = triage.get("total_received", 0)
        suppressed = total - triage.get("after_filter", total)

        # Based on data
        if suppressed > 0 and suppressed / max(total, 1) > 0.3:
            recs.append({
                "priority": "high",
                "action": "Tune detection rules to reduce noise at the source",
                "detail": f"{suppressed/max(total,1)*100:.0f}% suppression rate suggests "
                          f"detection rules need refinement to reduce false positives.",
            })

        escalated = actions.get("escalate", 0)
        if escalated > 5:
            recs.append({
                "priority": "high",
                "action": "Review escalated alerts for potential incident response activation",
                "detail": f"{escalated} critical alerts may indicate an active campaign.",
            })

        trust = data.get("trust", {})
        if trust.get("total_feedback", 0) < 20:
            recs.append({
                "priority": "medium",
                "action": "Increase analyst feedback to improve AI accuracy",
                "detail": "More TP/FP feedback will improve the AI's scoring and "
                          "reduce false positives over time.",
            })

        automation = data.get("automation", {})
        if automation.get("total_events", 0) == 0:
            recs.append({
                "priority": "medium",
                "action": "Enable automation rules for faster containment",
                "detail": "No automated actions were taken. Review and enable "
                          "containment rules for critical alert types.",
            })

        recs.append({
            "priority": "low",
            "action": "Schedule monthly AI model performance review",
            "detail": "Review trust score trends, false positive rates, and "
                      "adjust scoring weights as needed.",
        })

        return recs

    def _build_roi_summary(self, data: dict) -> dict:
        auto = data.get("automation", {})
        triage = data.get("triage", {})
        total = triage.get("total_received", 0)
        kept = triage.get("after_filter", total)

        time_saved_hrs = auto.get("total_time_saved_hours", 0)
        cost_saved = auto.get("estimated_cost_saved", 0)

        # Add filtering time savings (each suppressed alert saves ~5 min of analyst time)
        suppressed = total - kept
        filtering_time_saved = suppressed * 5 / 60  # hours
        filtering_cost_saved = filtering_time_saved * 85

        total_time = time_saved_hrs + filtering_time_saved
        total_cost = cost_saved + filtering_cost_saved

        # Annualized (assuming 250 working days, 1 batch per day)
        annual_time = total_time * 250
        annual_cost = total_cost * 250
        fte_equivalent = annual_time / 2080  # 2080 hours per FTE per year

        return {
            "batch_time_saved_hours": round(total_time, 1),
            "batch_cost_saved_usd": round(total_cost, 2),
            "annualized_time_saved_hours": round(annual_time, 0),
            "annualized_cost_saved_usd": round(annual_cost, 0),
            "fte_equivalent": round(fte_equivalent, 1),
            "alerts_automated_per_batch": auto.get("total_events", 0),
            "noise_reduction_pct": round(suppressed / max(total, 1) * 100, 1),
            "analyst_throughput_multiplier": round(total / max(kept, 1), 1),
        }

    def _time_period_label(self) -> str:
        now = datetime.now(timezone.utc)
        return f"Period ending {now.strftime('%B %d, %Y at %H:%M UTC')}"
