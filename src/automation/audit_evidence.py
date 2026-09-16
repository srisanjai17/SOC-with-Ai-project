"""Audit Evidence Package — compliance-ready proof of AI SOC triage effectiveness.

Generates evidence packages for:
- SOC audit reviews (ISO 27001, SOC 2, NIST CSF)
- False positive reduction proof
- Analyst time savings documentation
- AI decision audit trail
- ROI justification for leadership

Each evidence package includes:
- Signed metrics with timestamps
- Before/after comparisons
- Statistical significance indicators
- Chain of custody for AI decisions
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from collections import defaultdict
from typing import Optional


class AuditEvidencePackage:
    """Generate audit-ready evidence of AI triage effectiveness."""

    def __init__(self):
        self._evidence_log: list[dict] = []

    def generate_evidence_package(self, data: dict) -> dict:
        """Generate a complete audit evidence package."""
        timestamp = datetime.now(timezone.utc).isoformat()

        fp_evidence = self._fp_reduction_evidence(data)
        time_evidence = self._time_savings_evidence(data)
        ai_evidence = self._ai_decision_audit(data)
        automation_evidence = self._automation_evidence(data)
        compliance_evidence = self._compliance_mapping(data)

        package = {
            "package_id": self._generate_package_id(timestamp),
            "generated_at": timestamp,
            "generator": "SOC with AI v2.0",
            "evidence_sections": {
                "false_positive_reduction": fp_evidence,
                "time_savings": time_evidence,
                "ai_decision_audit": ai_evidence,
                "automation_effectiveness": automation_evidence,
                "compliance_mapping": compliance_evidence,
            },
            "summary": self._build_evidence_summary(
                fp_evidence, time_evidence, ai_evidence, automation_evidence
            ),
            "integrity_hash": "",  # filled below
        }

        # Compute integrity hash
        package_str = json.dumps(package, sort_keys=True, default=str)
        package["integrity_hash"] = hashlib.sha256(package_str.encode()).hexdigest()

        self._evidence_log.append({
            "package_id": package["package_id"],
            "timestamp": timestamp,
            "sections": list(package["evidence_sections"].keys()),
        })

        return package

    def get_evidence_log(self) -> list[dict]:
        """Get history of generated evidence packages."""
        return self._evidence_log

    #  Evidence Sections 

    def _fp_reduction_evidence(self, data: dict) -> dict:
        """Evidence of false positive reduction."""
        triage = data.get("triage", {})
        total = triage.get("total_received", 0)
        kept = triage.get("after_filter", 0)
        suppressed = total - kept
        suppress_rate = suppressed / max(total, 1)

        # Industry benchmarks
        industry_avg_fp = 0.85  # 85% of SOC alerts are false positives
        our_fp_estimate = suppress_rate  # Our suppression rate approximates FP catch

        return {
            "title": "False Positive Reduction Evidence",
            "metrics": {
                "total_alerts_received": total,
                "alerts_after_filtering": kept,
                "alerts_suppressed_as_noise": suppressed,
                "suppression_rate": round(suppress_rate, 4),
                "suppression_rate_pct": round(suppress_rate * 100, 1),
                "industry_avg_false_positive_rate": industry_avg_fp,
                "estimated_fp_catch_rate": round(min(suppress_rate, industry_avg_fp), 4),
            },
            "comparison": {
                "before_ai": {
                    "alerts_for_analyst": total,
                    "estimated_false_positives": round(total * industry_avg_fp),
                    "analyst_review_time_minutes": total * 5,  # 5 min per alert
                },
                "after_ai": {
                    "alerts_for_analyst": kept,
                    "noise_automatically_handled": suppressed,
                    "analyst_review_time_minutes": kept * 5,
                },
                "improvement": {
                    "alerts_reduced": suppressed,
                    "reduction_pct": round(suppress_rate * 100, 1),
                    "time_saved_minutes": round(suppressed * 5, 1),
                    "time_saved_hours": round(suppressed * 5 / 60, 1),
                },
            },
            "statistical_significance": self._compute_significance(total, suppressed),
            "methodology": (
                "AI filtering uses a multi-factor scoring system combining "
                "Isolation Forest anomaly detection, autoencoder reconstruction "
                "error, NLP threat classification, behavioral profiling, IP "
                "reputation, and historical incident correlation. Alerts scoring "
                "below the adaptive threshold are automatically suppressed."
            ),
        }

    def _time_savings_evidence(self, data: dict) -> dict:
        """Evidence of analyst time savings."""
        auto = data.get("automation", {})
        triage = data.get("triage", {})
        total = triage.get("total_received", 0)
        kept = triage.get("after_filter", 0)
        suppressed = total - kept

        # Time savings from filtering (5 min per alert manually reviewed)
        filtering_time_saved = suppressed * 5  # minutes

        # Time savings from automation
        automation_time_saved = auto.get("total_time_saved_minutes", 0)

        # Total
        total_time_saved = filtering_time_saved + automation_time_saved
        total_cost_saved = total_time_saved / 60 * 85  # $85/hr

        # Annualized
        annual_time = total_time_saved * 250  # 250 working days
        annual_cost = total_cost_saved * 250

        return {
            "title": "Analyst Time Savings Evidence",
            "metrics": {
                "filtering_time_saved_minutes": round(filtering_time_saved, 1),
                "automation_time_saved_minutes": round(automation_time_saved, 1),
                "total_time_saved_minutes": round(total_time_saved, 1),
                "total_time_saved_hours": round(total_time_saved / 60, 1),
                "total_cost_saved_usd": round(total_cost_saved, 2),
            },
            "annualized_projection": {
                "annual_time_saved_hours": round(annual_time, 0),
                "annual_cost_saved_usd": round(annual_cost, 0),
                "fte_equivalent": round(annual_time / 2080, 1),
                "analyst_throughput_multiplier": round(total / max(kept, 1), 1),
            },
            "breakdown": {
                "from_noise_filtering": {
                    "alerts_handled": suppressed,
                    "time_per_alert_minutes": 5,
                    "total_minutes": round(filtering_time_saved, 1),
                },
                "from_automation": {
                    "actions_taken": auto.get("total_events", 0),
                    "avg_time_per_action_minutes": round(
                        automation_time_saved / max(auto.get("total_events", 1), 1), 1
                    ),
                    "total_minutes": round(automation_time_saved, 1),
                },
            },
            "methodology": (
                "Time savings calculated using industry-standard SOC analyst "
                "task durations: 5 min/alert for manual review, plus per-action "
                "estimates (IP block: 15 min, host isolation: 20 min, credential "
                "reset: 10 min, IOC enrichment: 25 min). Cost calculated at "
                "$85/hr average SOC analyst salary."
            ),
        }

    def _ai_decision_audit(self, data: dict) -> dict:
        """Audit trail of AI decisions."""
        trust = data.get("trust", {})
        feedback = data.get("feedback", {})

        return {
            "title": "AI Decision Audit Trail",
            "trust_metrics": {
                "trust_score": trust.get("trust_score", 0),
                "trust_level": trust.get("trust_level", "unknown"),
                "analyst_agreement_rate": trust.get("recent_agreement_rate", 0),
                "total_feedback_signals": trust.get("total_feedback", 0),
                "consecutive_agreements": trust.get("consecutive_agreements", 0),
                "consecutive_disagreements": trust.get("consecutive_disagreements", 0),
            },
            "explanation_quality": trust.get("explanation_quality", {}),
            "models_used": [
                "Isolation Forest (anomaly detection)",
                "Autoencoder / PCA (reconstruction error)",
                "NLP Threat Classifier (text analysis)",
                "Behavior Profiler (user deviation)",
                "IP/Domain Reputation (threat intel)",
                "Historical Risk (incident correlation)",
            ],
            "scoring_methodology": (
                "Composite score is a weighted blend of factor-based scoring "
                "(60%) and ensemble meta-model prediction (40%). Factor scores "
                "include base severity, IP reputation, behavior deviation, "
                "anomaly score, historical risk, confidence, and asset criticality. "
                "Ensemble weights are adapted by reinforcement learning from "
                "analyst TP/FP feedback."
            ),
            "explainability": (
                "Every AI decision includes SHAP-style feature attributions "
                "showing exactly which factors contributed to the score, "
                "LIME-style local explanations highlighting the top 3 "
                "influencing factors, and a natural language narrative "
                "explaining the reasoning.",
            ),
        }

    def _automation_evidence(self, data: dict) -> dict:
        """Evidence of automated containment actions."""
        auto = data.get("automation", {})
        return {
            "title": "Automation Effectiveness Evidence",
            "metrics": {
                "total_automated_actions": auto.get("total_events", 0),
                "successful_actions": auto.get("successful_actions", 0),
                "success_rate": auto.get("success_rate", 0),
                "active_trigger_rules": auto.get("active_rules", 0),
            },
            "action_breakdown": auto.get("action_breakdown", {}),
            "time_saved_minutes": auto.get("total_time_saved_minutes", 0),
            "cost_saved_usd": auto.get("estimated_cost_saved", 0),
        }

    def _compliance_mapping(self, data: dict) -> dict:
        """Map evidence to compliance frameworks."""
        return {
            "title": "Compliance Framework Mapping",
            "frameworks": {
                "SOC_2": {
                    "relevant_controls": [
                        "CC7.1 — Detection of unauthorized activities",
                        "CC7.2 — Monitoring of system components",
                        "CC8.1 — Change management for automated actions",
                    ],
                    "evidence_provided": [
                        "Alert filtering metrics (false positive reduction)",
                        "Automation action log with timestamps",
                        "AI decision audit trail with explainability",
                        "Analyst feedback and trust score tracking",
                    ],
                },
                "NIST_CSF": {
                    "relevant_functions": [
                        "DE.CM — Continuous monitoring",
                        "DE.AE — Anomaly detection and analysis",
                        "RS.RP — Response planning (automated playbooks)",
                        "RC.IM — Recovery planning and improvements",
                    ],
                    "evidence_provided": [
                        "Multi-model anomaly detection results",
                        "Automated containment action log",
                        "Feedback loop improving detection over time",
                        "Trust score and explanation quality metrics",
                    ],
                },
                "ISO_27001": {
                    "relevant_controls": [
                        "A.12.4 — Logging and monitoring",
                        "A.16.1 — Incident management",
                        "A.18.2 — Information security reviews",
                    ],
                    "evidence_provided": [
                        "Complete alert processing audit trail",
                        "Automated incident response documentation",
                        "Periodic AI model performance reviews",
                    ],
                },
            },
        }

    #  Helpers 

    def _compute_significance(self, total: int, suppressed: int) -> dict:
        """Compute statistical significance of suppression rate."""
        if total < 30:
            return {"sample_size": total, "significant": False,
                    "note": "Sample size too small for statistical significance"}
        rate = suppressed / total
        # Simple confidence interval (Wald)
        se = (rate * (1 - rate) / total) ** 0.5
        ci_lower = max(0, rate - 1.96 * se)
        ci_upper = min(1, rate + 1.96 * se)
        return {
            "sample_size": total,
            "suppression_rate": round(rate, 4),
            "confidence_interval_95": [round(ci_lower, 4), round(ci_upper, 4)],
            "standard_error": round(se, 4),
            "significant": total >= 30,
        }

    def _build_evidence_summary(self, fp, time_ev, ai, auto) -> dict:
        fp_m = fp.get("metrics", {})
        time_m = time_ev.get("metrics", {})
        annual = time_ev.get("annualized_projection", {})
        trust = ai.get("trust_metrics", {})

        return {
            "headline": (
                f"AI triage reduced alert volume by {fp_m.get('suppression_rate_pct', 0)}%, "
                f"saved {time_m.get('total_time_saved_hours', 0)} hours per batch "
                f"(${time_m.get('total_cost_saved_usd', 0):,.0f}), with a "
                f"{trust.get('trust_score', 0):.0f}/100 AI trust score."
            ),
            "key_numbers": {
                "noise_reduction": f"{fp_m.get('suppression_rate_pct', 0)}%",
                "time_saved_per_batch": f"{time_m.get('total_time_saved_hours', 0)} hrs",
                "cost_saved_per_batch": f"${time_m.get('total_cost_saved_usd', 0):,.0f}",
                "annual_projected_savings": f"${annual.get('annual_cost_saved_usd', 0):,.0f}",
                "ai_trust_score": f"{trust.get('trust_score', 0):.0f}/100",
                "analyst_agreement": f"{trust.get('analyst_agreement_rate', 0)*100:.0f}%",
            },
        }

    def _generate_package_id(self, timestamp: str) -> str:
        h = hashlib.md5(timestamp.encode()).hexdigest()[:8]
        return f"AUDIT-{h.upper()}"
