"""Automated Report Generator — creates comprehensive evaluation reports.

Generates:
- Model performance reports with charts
- Ablation study reports
- Threshold optimization reports
- Compliance audit reports
- Executive summary reports
- Trend analysis reports

Output formats: JSON, Markdown, HTML
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional


class AutomatedReportGenerator:
    """Generate automated evaluation reports."""

    def generate_performance_report(self, evaluator, title: str = "AI Triage Performance Report") -> dict:
        """Generate a comprehensive performance report."""
        summary = evaluator.get_summary()
        metrics = summary["current_metrics"]
        optimal = summary["optimal_threshold"]
        model_contrib = summary["model_contributions"]
        ablation = summary["ablation_study"]
        performance_trend = evaluator.performance_over_time()

        return {
            "title": title,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "executive_summary": self._build_executive_summary(metrics, optimal, performance_trend),
            "current_performance": metrics,
            "optimal_threshold": optimal,
            "model_contributions": model_contrib,
            "ablation_study": ablation,
            "performance_trend": performance_trend,
            "recommendations": self._build_recommendations(metrics, optimal, model_contrib, ablation),
        }

    def generate_markdown_report(self, report: dict) -> str:
        """Convert report to markdown format."""
        lines = [
            f"# {report['title']}",
            f"*Generated: {report['generated_at']}*",
            "",
            "---",
            "",
            "## Executive Summary",
            "",
            report["executive_summary"],
            "",
            "---",
            "",
            "## Current Performance",
            "",
        ]

        m = report["current_performance"]
        lines.extend([
            "| Metric | Value |",
            "|--------|-------|",
            f"| Precision | {m.get('precision', 0):.1%} |",
            f"| Recall | {m.get('recall', 0):.1%} |",
            f"| F1 Score | {m.get('f1_score', 0):.1%} |",
            f"| Accuracy | {m.get('accuracy', 0):.1%} |",
            f"| AUC-ROC | {m.get('auc_roc', 0):.3f} |",
            f"| MCC | {m.get('mcc', 0):.3f} |",
            f"| Calibration Error | {m.get('calibration_error', 0):.3f} |",
            f"| Total Labeled | {m.get('total_labeled', 0)} |",
            "",
            "### Confusion Matrix",
            "",
            f"|  | Predicted TP | Predicted FP |",
            f"|---|---|---|",
            f"| **Actual TP** | {m.get('true_positives', 0)} | {m.get('false_negatives', 0)} |",
            f"| **Actual FP** | {m.get('false_positives', 0)} | {m.get('true_negatives', 0)} |",
            "",
        ])

        # Optimal threshold
        opt = report["optimal_threshold"]
        lines.extend([
            "---",
            "",
            "## Optimal Threshold",
            "",
            f"- **Optimal Threshold:** {opt.get('optimal_threshold', 5.0):.1f}",
            f"- **Best F1 Score:** {opt.get('best_f1', 0):.3f}",
            "",
        ])

        # Model contributions
        mc = report["model_contributions"]
        if mc:
            lines.extend([
                "---",
                "",
                "## Model Contributions",
                "",
                "| Model | Accuracy | Avg Score | Predictions |",
                "|-------|----------|-----------|-------------|",
            ])
            for name, stats in sorted(mc.items(), key=lambda x: -x[1].get("accuracy", 0)):
                lines.append(
                    f"| {name} | {stats.get('accuracy', 0):.1%} | "
                    f"{stats.get('avg_score', 0):.3f} | {stats.get('total_predictions', 0)} |"
                )
            lines.append("")

        # Ablation study
        ab = report["ablation_study"]
        if ab and len(ab) > 1:
            lines.extend([
                "---",
                "",
                "## Ablation Study",
                "",
                "Impact of removing each model from the ensemble:",
                "",
                "| Removed Model | F1 Score | Impact |",
                "|---------------|----------|--------|",
            ])
            for key, val in ab.items():
                if key == "full_ensemble":
                    lines.append(f"| **Full Ensemble** | **{val:.3f}** | — |")
                elif isinstance(val, dict):
                    impact = val.get("impact", 0)
                    icon = "↓" if impact > 0 else "↑" if impact < 0 else "="
                    lines.append(
                        f"| {key.replace('without_', '')} | {val.get('f1_score', 0):.3f} | "
                        f"{icon} {abs(impact):.3f} |"
                    )
            lines.append("")

        # Recommendations
        recs = report["recommendations"]
        if recs:
            lines.extend([
                "---",
                "",
                "## Recommendations",
                "",
            ])
            for i, rec in enumerate(recs, 1):
                priority = {"high": "", "medium": "", "low": ""}.get(rec.get("priority", "medium"), "")
                lines.append(f"{i}. {priority} **{rec['title']}** — {rec['detail']}")
            lines.append("")

        return "\n".join(lines)

    def generate_html_report(self, report: dict) -> str:
        """Generate a standalone HTML report."""
        metrics = report["current_performance"]
        model_contrib = report["model_contributions"]

        # Build model contribution bars
        model_bars = ""
        for name, stats in sorted(model_contrib.items(), key=lambda x: -x[1].get("accuracy", 0)):
            acc = stats.get("accuracy", 0) * 100
            color = "#2ed573" if acc > 70 else "#ffa502" if acc > 50 else "#ff4757"
            model_bars += f"""
            <div style="display:flex;align-items:center;gap:8px;margin:4px 0">
                <span style="width:120px;font-size:12px;color:#8b8fa3;text-align:right">{name}</span>
                <div style="flex:1;height:16px;background:#232736;border-radius:3px;overflow:hidden">
                    <div style="width:{acc}%;height:100%;background:{color};border-radius:3px"></div>
                </div>
                <span style="width:50px;font-size:12px;font-weight:600;color:{color}">{acc:.0f}%</span>
            </div>"""

        return f"""<!DOCTYPE html>
<html><head><title>{report['title']}</title>
<style>
body {{ font-family:'Segoe UI',sans-serif; background:#0f1117; color:#e4e6ef; padding:2rem; max-width:900px; margin:0 auto; }}
h1 {{ color:#7b7fd4; border-bottom:2px solid #5f5fc4; padding-bottom:0.5rem; }}
h2 {{ color:#8b8fa3; font-size:0.9rem; text-transform:uppercase; letter-spacing:0.05em; margin-top:2rem; }}
.metric-grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin:1rem 0; }}
.metric-card {{ background:#1a1d27; border:1px solid #2d3148; border-radius:8px; padding:1rem; text-align:center; }}
.metric-card .value {{ font-size:1.5rem; font-weight:700; }}
.metric-card .label {{ font-size:0.7rem; color:#8b8fa3; margin-top:0.2rem; }}
.confusion {{ display:grid; grid-template-columns:repeat(3,1fr); gap:4px; margin:1rem 0; }}
.confusion div {{ padding:0.5rem; text-align:center; border-radius:4px; font-size:0.8rem; }}
.tp {{ background:rgba(46,213,115,0.2); color:#2ed573; }}
.fp {{ background:rgba(255,71,87,0.2); color:#ff4757; }}
.fn {{ background:rgba(255,165,2,0.2); color:#ffa502; }}
.tn {{ background:rgba(112,161,255,0.2); color:#70a1ff; }}
.summary {{ background:#1a1d27; border-left:3px solid #5f5fc4; padding:1rem; border-radius:0 8px 8px 0; margin:1rem 0; font-size:0.85rem; line-height:1.6; color:#8b8fa3; }}
</style></head><body>
<h1>{report['title']}</h1>
<p style="color:#8b8fa3;font-size:0.8rem">Generated: {report['generated_at']}</p>

<h2>Executive Summary</h2>
<div class="summary">{report['executive_summary']}</div>

<h2>Performance Metrics</h2>
<div class="metric-grid">
    <div class="metric-card"><div class="value" style="color:#2ed573">{metrics.get('precision',0):.0%}</div><div class="label">Precision</div></div>
    <div class="metric-card"><div class="value" style="color:#70a1ff">{metrics.get('recall',0):.0%}</div><div class="label">Recall</div></div>
    <div class="metric-card"><div class="value" style="color:#5f5fc4">{metrics.get('f1_score',0):.0%}</div><div class="label">F1 Score</div></div>
    <div class="metric-card"><div class="value" style="color:#ffa502">{metrics.get('accuracy',0):.0%}</div><div class="label">Accuracy</div></div>
    <div class="metric-card"><div class="value" style="color:#ff7f50">{metrics.get('auc_roc',0):.3f}</div><div class="label">AUC-ROC</div></div>
    <div class="metric-card"><div class="value" style="color:#2ed573">{metrics.get('mcc',0):.3f}</div><div class="label">MCC</div></div>
    <div class="metric-card"><div class="value" style="color:#70a1ff">{metrics.get('calibration_error',0):.3f}</div><div class="label">Calibration Error</div></div>
    <div class="metric-card"><div class="value" style="color:#8b8fa3">{metrics.get('total_labeled',0)}</div><div class="label">Labeled Samples</div></div>
</div>

<h2>Confusion Matrix</h2>
<div class="confusion">
    <div></div><div style="font-weight:600;color:#8b8fa3">Pred Positive</div><div style="font-weight:600;color:#8b8fa3">Pred Negative</div>
    <div style="font-weight:600;color:#8b8fa3">Actual Positive</div>
    <div class="tp"><strong>{metrics.get('true_positives',0)}</strong><br>True Positive</div>
    <div class="fn"><strong>{metrics.get('false_negatives',0)}</strong><br>False Negative</div>
    <div style="font-weight:600;color:#8b8fa3">Actual Negative</div>
    <div class="fp"><strong>{metrics.get('false_positives',0)}</strong><br>False Positive</div>
    <div class="tn"><strong>{metrics.get('true_negatives',0)}</strong><br>True Negative</div>
</div>

<h2>Model Contributions</h2>
{model_bars}

</body></html>"""

    #  Helpers 

    def _build_executive_summary(self, metrics: dict, optimal: dict, trend: dict) -> str:
        parts = []

        f1 = metrics.get("f1_score", 0)
        precision = metrics.get("precision", 0)
        recall = metrics.get("recall", 0)

        parts.append(
            f"The AI triage system achieves an **F1 score of {f1:.1%}** "
            f"(Precision: {precision:.1%}, Recall: {recall:.1%}) "
            f"at the current threshold of {metrics.get('threshold', 5.0):.1f}."
        )

        if optimal.get("best_f1", 0) > f1:
            parts.append(
                f"Optimal threshold analysis suggests adjusting to "
                f"{optimal.get('optimal_threshold', 5.0):.1f} for a potential "
                f"F1 improvement to {optimal.get('best_f1', 0):.1%}."
            )

        trend_dir = trend.get("trend", "unknown")
        if trend_dir == "improving":
            parts.append("Performance is **improving** over time as the system learns from analyst feedback.")
        elif trend_dir == "degrading":
            parts.append("Performance is **degrading** — review scoring weights and consider retraining.")
        else:
            parts.append("Performance is **stable** across recent predictions.")

        return " ".join(parts)

    def _build_recommendations(self, metrics: dict, optimal: dict,
                               model_contrib: dict, ablation: dict) -> list[dict]:
        recs = []

        # Threshold optimization
        if optimal.get("best_f1", 0) > metrics.get("f1_score", 0) + 0.05:
            recs.append({
                "priority": "high",
                "title": "Adjust scoring threshold",
                "detail": f"Current threshold {metrics.get('threshold', 5.0):.1f} is suboptimal. "
                          f"Recommend adjusting to {optimal.get('optimal_threshold', 5.0):.1f} "
                          f"for +{(optimal.get('best_f1', 0) - metrics.get('f1_score', 0))*100:.1f}% F1 improvement.",
            })

        # Model contribution
        if model_contrib:
            worst_model = min(model_contrib.items(), key=lambda x: x[1].get("accuracy", 1))
            if worst_model[1].get("accuracy", 0) < 0.5:
                recs.append({
                    "priority": "medium",
                    "title": f"Review {worst_model[0]} model",
                    "detail": f"Model accuracy is {worst_model[1].get('accuracy', 0):.0%}. "
                              f"Consider retraining with more data or adjusting its weight.",
                })

        # Ablation
        if ablation:
            biggest_impact = None
            max_impact = 0
            for key, val in ablation.items():
                if key != "full_ensemble" and isinstance(val, dict):
                    impact = val.get("impact", 0)
                    if impact > max_impact:
                        max_impact = impact
                        biggest_impact = key.replace("without_", "")
            if biggest_impact and max_impact > 0.05:
                recs.append({
                    "priority": "medium",
                    "title": f"Critical model: {biggest_impact}",
                    "detail": f"Removing {biggest_impact} causes a {max_impact:.1%} F1 drop. "
                              f"Ensure this model has adequate training data.",
                })

        # Calibration
        if metrics.get("calibration_error", 0) > 0.15:
            recs.append({
                "priority": "medium",
                "title": "Improve model calibration",
                "detail": f"ECE is {metrics.get('calibration_error', 0):.3f}. "
                          f"AI confidence levels may not match actual accuracy. "
                          f"Consider temperature scaling or more feedback data.",
            })

        # Data quantity
        if metrics.get("total_labeled", 0) < 100:
            recs.append({
                "priority": "low",
                "title": "Collect more labeled data",
                "detail": f"Only {metrics.get('total_labeled', 0)} labeled predictions available. "
                          f"More analyst feedback will improve evaluation confidence.",
            })

        return recs
