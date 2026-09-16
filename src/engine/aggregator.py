"""Triage Aggregator — orchestrates the full AI-powered triage pipeline.

Pipeline:
  1. Filter out noise / duplicates / known false-positives
  2. Correlate remaining alerts into groups
  3. Adaptive severity scoring (ML + reputation + behavior + history)
  4. Generate data-driven explanations with adaptive context
  5. Assign actions based on composite score
  6. Optionally push results to SIEM/SOAR platforms
  7. Return a sorted, annotated list of TriageResults
"""

from __future__ import annotations

from typing import Optional

from src.models import (
    Alert,
    CorrelatedGroup,
    TriageAction,
    TriageResult,
)

from .correlator import AlertCorrelator
from .explainer import AlertExplainer
from .feedback import FeedbackLoop
from .filter import AlertFilter
from .prioritizer import AlertPrioritizer
from .scorer import AdaptiveSeverityScorer
from ..soar.playbooks import PlaybookEngine
from ..soar.actions import ActionRegistry
from ..soar.incident_playbook_engine import IncidentPlaybookEngine
from ..ml.monitor import model_monitor
import logging

logger = logging.getLogger(__name__)


# Score thresholds for action assignment
THRESHOLDS = {
    TriageAction.ESCALATE: 7.0,
    TriageAction.INVESTIGATE: 4.0,
    TriageAction.MONITOR: 2.0,
}


class TriageAggregator:
    """End-to-end triage: filter -> correlate -> adaptive score -> explain.

    Now includes:
    - Adaptive severity scoring (ML anomaly detection, IP reputation,
      user behavior deviation, historical incident data)
    - Analyst feedback loop integration
    - Optional SIEM/SOAR platform push
    """

    def __init__(
        self,
        alert_filter: Optional[AlertFilter] = None,
        correlator: Optional[AlertCorrelator] = None,
        prioritizer: Optional[AlertPrioritizer] = None,
        explainer: Optional[AlertExplainer] = None,
        adaptive_scorer: Optional[AdaptiveSeverityScorer] = None,
        feedback_loop: Optional[FeedbackLoop] = None,
    ):
        self.filter = alert_filter or AlertFilter()
        self.correlator = correlator or AlertCorrelator()
        self.prioritizer = prioritizer or AlertPrioritizer()
        self.explainer = explainer or AlertExplainer()
        self.adaptive_scorer = adaptive_scorer or AdaptiveSeverityScorer()
        self.feedback_loop = feedback_loop or FeedbackLoop()
        self.feedback_loop.set_scorer(self.adaptive_scorer)

        # SOAR playbook engine
        self.action_registry = ActionRegistry(dry_run=True)
        self.playbook_engine = PlaybookEngine(action_registry=self.action_registry)

        # Incident playbook engine (severity-threshold → lifecycle → containment)
        self.incident_engine = IncidentPlaybookEngine(
            action_registry=self.action_registry,
            severity_threshold=4.0,
        )

        # Webhook notification engine
        from src.soar.webhook_engine import WebhookEngine
        self.webhook_engine = WebhookEngine(dry_run=True)

        # Registered integration adapters
        self._integrations: list = []

    def register_integration(self, adapter):
        """Register a SIEM/SOAR adapter for output."""
        self._integrations.append(adapter)

    def triage(self, alerts: list[Alert]) -> list[TriageResult]:
        """Run the full pipeline and return prioritised results."""
        # 1. Filter
        kept, suppressed = self.filter.filter_alerts(alerts)

        # 2. Correlate
        groups = self.correlator.correlate(kept)

        # 3-5. Adaptive score, group-boost, explain, assign action
        results: list[TriageResult] = []
        for alert in kept:
            # Adaptive scoring (ML + reputation + behavior + history)
            adaptive = self.adaptive_scorer.score(alert)
            adaptive_score = adaptive["composite"]

            # Also compute the static prioritizer score for the breakdown
            static = self.prioritizer.score(alert)

            # Boost score for alerts that belong to a correlated group
            group = self.correlator.get_group_for_alert(alert.id)
            correlation_boost = 0.0
            if group:
                group_size_factor = min(len(group.alert_ids) / 5.0, 1.0)
                correlation_boost = group_size_factor * 0.15 * 10.0

            # Merge the two scoring approaches: weighted blend
            final_score = (adaptive_score * 0.65) + (static.composite * 0.25) + (correlation_boost * 0.10)
            final_score = round(min(10.0, max(0.0, final_score)), 2)

            # Build a PriorityScore that captures both approaches
            factors = adaptive.get("factors", {})
            priority = static.model_copy(update={
                "threat_score": round(factors.get("base_severity", 0.5), 3),
                "asset_score": round(factors.get("asset_criticality", 0.5), 3),
                "confidence_score": round(factors.get("confidence", 0.5), 3),
                "correlation_score": round(
                    min(len(group.alert_ids) / 5.0, 1.0) if group else 0.0, 3
                ),
                "temporal_score": round(static.temporal_score, 3),
                "composite": final_score,
            })

            action = self._assign_action(final_score)

            # Generate explanation with adaptive context
            explanation = self.explainer.explain(
                alert, priority, action,
                adaptive_context=adaptive,
            )

            result = TriageResult(
                alert_id=alert.id,
                priority=priority,
                action=action,
                explanation=explanation,
                group_id=group.group_id if group else None,
            )
            results.append(result)

        # Update group priorities
        for group in groups.values():
            max_priority = 0.0
            for r in results:
                if r.group_id == group.group_id:
                    max_priority = max(max_priority, r.priority.composite)
            group.highest_priority = round(max_priority, 2)

        # Sort by composite score descending
        results.sort(key=lambda r: r.priority.composite, reverse=True)

        # Record predictions to model performance monitor
        for r in results:
            predicted_class = "threat" if r.priority.composite >= 4.0 else "normal"
            model_monitor.record_ensemble_prediction(
                composite_score=r.priority.composite,
                model_scores={},
                predicted_class=predicted_class,
                alert_id=r.alert_id,
            )

        # Execute playbooks for escalated/investigate alerts
        alert_map = {a.id: a for a in kept}
        playbook_results = []
        for r in results:
            action_str = r.action if isinstance(r.action, str) else r.action.value
            if action_str in ('escalate', 'investigate'):
                alert = alert_map.get(r.alert_id)
                if alert:
                    pb_results = self.playbook_engine.evaluate(alert, r.action)
                    playbook_results.extend(pb_results)

        self._last_playbook_results = playbook_results

        # Create incidents for high-severity alerts and auto-contain
        alert_map_for_incidents = {a.id: a for a in kept}
        incident_result = self.incident_engine.process_triage_results(
            results, alert_map_for_incidents
        )
        self._last_incident_result = incident_result

        # Fire webhook notifications for new incidents
        from src.soar.webhook_engine import WebhookEvent
        for inc in incident_result.get('incidents', []):
            self.webhook_engine.notify(WebhookEvent.INCIDENT_CREATED, inc)

        return results

    def triage_summary(self, alerts: list[Alert]) -> dict:
        """Run triage and return a structured summary."""
        results = self.triage(alerts)
        groups = self.correlator.correlate(alerts)

        action_counts = {}
        for r in results:
            action_counts[r.action] = action_counts.get(r.action, 0) + 1

        return {
            "total_alerts_received": len(alerts),
            "after_filtering": len(results),
            "suppressed": self.filter.get_stats(),
            "correlated_groups": len(groups),
            "action_distribution": action_counts,
            "results": [r.model_dump() for r in results],
            "groups": {k: v.model_dump() for k, v in groups.items()},
            "adaptive_scorer": self.adaptive_scorer.get_stats(),
            "feedback": self.feedback_loop.get_metrics(),
        }

    def submit_feedback(
        self,
        alert: Alert,
        is_true_positive: bool,
        analyst_id: str = "system",
        note: str = "",
        composite_score: float = 5.0,
    ) -> dict:
        """Process analyst feedback on an alert."""
        # Update feedback loop (persistence + metrics)
        fb_result = self.feedback_loop.submit_feedback(
            alert, is_true_positive, analyst_id, note,
        )
        # Update adaptive scorer + ensemble RL
        rl_result = self.adaptive_scorer.record_feedback(alert, is_true_positive)
        # Update trust engine with composite score for agreement tracking
        trust_result = self.adaptive_scorer.trust_engine.process_feedback(
            alert_id=alert.id,
            is_true_positive=is_true_positive,
            composite_score=composite_score,
        )
        fb_result["rl_learning"] = rl_result
        fb_result["trust"] = trust_result

        # Record feedback to model performance monitor
        model_monitor.record_feedback(
            alert_id=alert.id,
            is_true_positive=is_true_positive,
        )

        # Record prediction for evaluation metrics
        if not hasattr(self, '_evaluator'):
            from src.evaluation.evaluator import ModelEvaluator
            self._evaluator = ModelEvaluator()
        # Build model scores dict from RL result
        model_scores = {}
        for mo in rl_result.get("model_scores", {}).values() if isinstance(rl_result, dict) else []:
            if isinstance(mo, dict) and "score" in mo:
                model_scores[mo.get("model_name", "unknown")] = mo["score"]
        self._evaluator.record_prediction(
            alert_id=alert.id,
            composite_score=composite_score,
            model_scores=model_scores,
            was_true_positive=is_true_positive,
        )

        return fb_result

    def get_playbook_results(self) -> list[dict]:
        """Get results of playbook executions from the last triage run."""
        return getattr(self, '_last_playbook_results', [])

    def get_incident_result(self) -> dict:
        """Get incident creation results from the last triage run."""
        return getattr(self, '_last_incident_result', {
            'incidents_created': 0,
            'incidents_contained': 0,
            'incidents': [],
            'metrics': self.incident_engine.get_metrics(),
        })

    def get_soar_stats(self) -> dict:
        """Get SOAR orchestration statistics."""
        return {
            "playbooks": self.playbook_engine.get_stats(),
            "actions": self.action_registry.get_stats(),
            "execution_history": self.playbook_engine.get_execution_history()[-10:],
            "incidents": self.incident_engine.get_metrics(),
        }

    def push_to_integrations(
        self,
        results: list[TriageResult],
        alerts: list[Alert],
    ) -> list[dict]:
        """Push triaged results to all registered SIEM/SOAR platforms."""
        outputs = []
        for adapter in self._integrations:
            try:
                output = adapter.push_alerts(results, alerts)
                outputs.append(output)
            except Exception as e:
                logger.error("Unexpected error: %s" % e)
                outputs.append({
                    "adapter": adapter.name,
                    "status": "error",
                    "error": str(e),
                })
        return outputs

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    @staticmethod
    def _assign_action(composite: float) -> TriageAction:
        if composite >= THRESHOLDS[TriageAction.ESCALATE]:
            return TriageAction.ESCALATE
        if composite >= THRESHOLDS[TriageAction.INVESTIGATE]:
            return TriageAction.INVESTIGATE
        if composite >= THRESHOLDS[TriageAction.MONITOR]:
            return TriageAction.MONITOR
        return TriageAction.SUPPRESS
