"""AI Incident Report Generator — creates leadership-ready reports.

Generates structured reports with:
  - Executive summary (one paragraph for C-suite)
  - Key metrics dashboard
  - Incident timeline
  - Threat landscape analysis
  - Recommendations
  - ROI justification

Reports are generated from triage data, feedback metrics, and baseline
comparisons. Output formats: text, JSON, markdown.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from src.models import Alert, TriageResult


class IncidentReportGenerator:
    """Generate AI-driven incident reports for leadership."""

    def generate_executive_summary(
        self,
        alerts: list[Alert],
        results: list[TriageResult],
        playbook_results: list[dict],
        fp_metrics: dict,
        time_metrics: dict,
    ) -> str:
        """Generate a one-paragraph executive summary."""
        total = len(alerts)
        kept = len(results)
        suppressed = total - kept
        suppression_pct = (suppressed / max(total, 1)) * 100

        # Count escalated
        escalated = sum(1 for r in results if r.action in ("escalate",))
        investigate = sum(1 for r in results if r.action == "investigate")

        # Playbook stats
        actions_taken = sum(len(pb.get("actions", [])) for pb in playbook_results)
        playbooks_run = len(playbook_results)

        # Cost savings
        saved_hours = time_metrics.get("total_time_saved_hours", 0)
        saved_cost = time_metrics.get("total_cost_saved_usd", 0)

        # Severity breakdown
        sev_counts = {}
        for r in results:
            action = r.action if isinstance(r.action, str) else r.action.value
            sev_counts[action] = sev_counts.get(action, 0) + 1

        report = (
            f"During this monitoring period, the AI Triage System processed "
            f"{total:,} security alerts. After intelligent filtering, "
            f"{suppression_pct:.0f}% of noise was automatically suppressed, "
            f"reducing the analyst workload from {total:,} alerts to "
            f"{kept:,} actionable items. Of these, {escalated} were escalated "
            f"as critical requiring immediate attention, and {investigate} "
            f"were flagged for investigation. The SOAR orchestration engine "
            f"executed {playbooks_run} automated playbooks, taking {actions_taken} "
            f"containment actions (IP blocks, host isolations, credential resets) "
            f"in real-time. This automation saved an estimated {saved_hours:.1f} "
            f"analyst hours (${saved_cost:,.0f} in labor costs)."
        )

        if fp_metrics.get("ai_performance", {}).get("estimated_fp_catch_rate"):
            fp_rate = fp_metrics["ai_performance"]["estimated_fp_catch_rate"] * 100
            report += (
                f" The AI achieved a {fp_rate:.0f}% estimated false-positive "
                f"detection rate, significantly reducing alert fatigue."
            )

        return report

    def generate_full_report(
        self,
        alerts: list[Alert],
        results: list[TriageResult],
        playbook_results: list[dict],
        fp_metrics: dict,
        time_metrics: dict,
        soar_stats: dict,
    ) -> dict:
        """Generate a complete incident report."""
        now = datetime.now(timezone.utc)

        total = len(alerts)
        kept = len(results)
        suppressed = total - kept

        # Action distribution
        action_dist = {}
        for r in results:
            action = r.action if isinstance(r.action, str) else r.action.value
            action_dist[action] = action_dist.get(action, 0) + 1

        # Category distribution
        cat_dist = {}
        for a in alerts:
            cat_dist[a.category] = cat_dist.get(a.category, 0) + 1

        # Top threats
        top_threats = []
        for r in results[:10]:
            top_threats.append({
                "title": r.explanation.summary[:100],
                "score": r.priority.composite,
                "action": r.action,
                "mitre": r.explanation.mitre_mapping,
                "group": r.group_id,
            })

        # Playbook summary
        playbook_summary = {}
        for pb in playbook_results:
            name = pb.get("playbook_name", "unknown")
            if name not in playbook_summary:
                playbook_summary[name] = {"count": 0, "actions": 0}
            playbook_summary[name]["count"] += 1
            playbook_summary[name]["actions"] += len(pb.get("actions", []))

        # ROI calculation
        saved_hours = time_metrics.get("total_time_saved_hours", 0)
        saved_cost = time_metrics.get("total_cost_saved_usd", 0)
        annual_cost = time_metrics.get("cost_estimates", {}).get("annualized_savings_usd", 0)

        executive_summary = self.generate_executive_summary(
            alerts, results, playbook_results, fp_metrics, time_metrics
        )

        return {
            "report_metadata": {
                "title": "AI-Driven SOC Triage Report",
                "generated_at": now.isoformat(),
                "period": "Last monitoring batch",
                "system": "SOC with AI v2",
            },

            "executive_summary": executive_summary,

            "key_metrics": {
                "total_alerts_processed": total,
                "after_ai_filtering": kept,
                "noise_suppressed": suppressed,
                "suppression_rate": f"{suppressed / max(total, 1) * 100:.1f}%",
                "escalated": action_dist.get("escalate", 0),
                "investigated": action_dist.get("investigate", 0),
                "monitored": action_dist.get("monitor", 0),
                "auto_suppressed": action_dist.get("suppress", 0),
            },

            "threat_landscape": {
                "alert_categories": cat_dist,
                "top_threats": top_threats,
                "correlated_groups": len(set(r.group_id for r in results if r.group_id)),
                "critical_alerts": sum(1 for a in alerts if a.severity == "critical"),
                "high_alerts": sum(1 for a in alerts if a.severity == "high"),
            },

            "ai_performance": {
                "false_positive_reduction": fp_metrics.get("reduction_summary", {}),
                "detection_accuracy": fp_metrics.get("ai_performance", {}),
                "filter_rules_active": fp_metrics.get("filter_rule_effectiveness", {}),
            },

            "automated_response": {
                "playbooks_executed": len(playbook_results),
                "total_actions_taken": sum(len(pb.get("actions", [])) for pb in playbook_results),
                "playbook_breakdown": playbook_summary,
                "actions": soar_stats.get("actions", {}),
            },

            "roi": {
                "time_saved_hours": round(saved_hours, 2),
                "cost_saved_usd": round(saved_cost, 2),
                "annualized_savings_usd": round(annual_cost, 2),
                "analyst_heads_equivalent": round(saved_hours / 40, 2),
                "throughput_multiplier": time_metrics.get("capacity", {}).get("capacity_multiplier", "N/A"),
            },

            "recommendations": self._generate_recommendations(
                alerts, results, fp_metrics, time_metrics
            ),
        }

    def generate_markdown_report(self, report_data: dict) -> str:
        """Convert report data to markdown format for easy reading."""
        meta = report_data.get("report_metadata", {})
        km = report_data.get("key_metrics", {})
        tl = report_data.get("threat_landscape", {})
        ap = report_data.get("ai_performance", {})
        ar = report_data.get("automated_response", {})
        roi = report_data.get("roi", {})
        recs = report_data.get("recommendations", [])

        md = f"""# {meta.get('title', 'SOC Report')}

**Generated:** {meta.get('generated_at', 'N/A')}
**System:** {meta.get('system', 'SOC with AI')}

---

## Executive Summary

{report_data.get('executive_summary', 'N/A')}

---

## Key Metrics

| Metric | Value |
|--------|-------|
| Total alerts processed | {km.get('total_alerts_processed', 0):,} |
| After AI filtering | {km.get('after_ai_filtering', 0):,} |
| Noise suppressed | {km.get('noise_suppressed', 0):,} ({km.get('suppression_rate', 'N/A')}) |
| Escalated (critical) | {km.get('escalated', 0)} |
| Under investigation | {km.get('investigated', 0)} |
| Monitored | {km.get('monitored', 0)} |

---

## Threat Landscape

- **Critical alerts:** {tl.get('critical_alerts', 0)}
- **High alerts:** {tl.get('high_alerts', 0)}
- **Correlated attack groups:** {tl.get('correlated_groups', 0)}

### Top Threats

"""
        for t in tl.get("top_threats", [])[:5]:
            md += f"- **[{t.get('score', 0):.1f}/10]** {t.get('title', '')} ({t.get('mitre', '')})\n"

        md += f"""
---

## AI Performance

- **Suppression rate:** {ap.get('false_positive_reduction', {}).get('noise_removed_pct', 'N/A')}
- **FP catch rate:** {ap.get('detection_accuracy', {}).get('estimated_fp_catch_rate_pct', 'N/A')}
- **Industry baseline FP rate:** 85%

---

## Automated Response

- **Playbooks executed:** {ar.get('playbooks_executed', 0)}
- **Actions taken:** {ar.get('total_actions_taken', 0)}
- **IPs blocked:** {ar.get('actions', {}).get('blocked_ips', 0)}
- **Hosts isolated:** {ar.get('actions', {}).get('isolated_hosts', 0)}

---

## ROI

| Metric | Value |
|--------|-------|
| Time saved | {roi.get('time_saved_hours', 0):.1f} hours |
| Cost saved | ${roi.get('cost_saved_usd', 0):,.2f} |
| Annualized savings | ${roi.get('annualized_savings_usd', 0):,.2f} |
| Analyst capacity freed | {roi.get('analyst_heads_equivalent', 0):.2f} FTE |
| Throughput multiplier | {roi.get('throughput_multiplier', 'N/A')} |

---

## Recommendations

"""
        for i, rec in enumerate(recs, 1):
            md += f"{i}. {rec}\n"

        return md

    def _generate_recommendations(
        self,
        alerts: list[Alert],
        results: list[TriageResult],
        fp_metrics: dict,
        time_metrics: dict,
    ) -> list[str]:
        """Generate AI-driven recommendations based on the data."""
        recs = []

        # Check suppression rate
        suppression = fp_metrics.get("reduction_summary", {})
        if suppression.get("noise_removed_pct", "").replace("%", "").strip():
            rate = float(suppression["noise_removed_pct"].replace("%", "").strip())
            if rate > 50:
                recs.append(
                    f"AI filtering is suppressing {rate:.0f}% of alerts — "
                    f"review suppression rules quarterly to ensure no genuine threats are missed."
                )

        # Check for concentrated threats
        cat_dist = {}
        for a in alerts:
            cat_dist[a.category] = cat_dist.get(a.category, 0) + 1
        top_cat = max(cat_dist.items(), key=lambda x: x[1], default=("unknown", 0))
        if top_cat[1] > len(alerts) * 0.3:
            recs.append(
                f"The '{top_cat[0]}' category represents {top_cat[1]/len(alerts)*100:.0f}% "
                f"of alerts. Consider tuning detection rules for this category to reduce noise."
            )

        # Check correlated groups
        groups = set(r.group_id for r in results if r.group_id)
        if len(groups) > 5:
            recs.append(
                f"{len(groups)} correlated attack groups detected — "
                f"investigate whether these represent a coordinated campaign."
            )

        # Check escalated count
        escalated = sum(1 for r in results if r.action == "escalate")
        if escalated > 10:
            recs.append(
                f"{escalated} alerts escalated — consider adding more automated "
                f"containment playbooks to reduce manual escalation volume."
            )

        # ROI recommendation
        savings = time_metrics.get("cost_estimates", {}).get("annualized_savings_usd", 0)
        if savings > 0:
            recs.append(
                f"Projected annual savings of ${savings:,.0f} justify continued "
                f"investment in AI triage. Consider expanding to cover additional "
                f"log sources."
            )

        # General best practices
        recs.append(
            "Schedule monthly review of AI model performance and suppression "
            "rules to maintain accuracy as the threat landscape evolves."
        )

        return recs
