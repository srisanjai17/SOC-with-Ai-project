"""Model Evaluator — comprehensive evaluation metrics for AI triage system.

Computes:
- Precision, Recall, F1-Score at various thresholds
- Area Under ROC Curve (AUC)
- Expected Calibration Error (ECE)
- Matthews Correlation Coefficient (MCC)
- Confusion Matrix
- Per-model contribution analysis
- Ablation study (what happens when you remove each model)
- Performance over time (rolling metrics)
- Threshold optimization
"""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional


class ModelEvaluator:
    """Comprehensive evaluation of the AI triage system."""

    def __init__(self):
        self._predictions: list[dict] = []
        self._history: list[dict] = []

    def record_prediction(
        self,
        alert_id: str,
        composite_score: float,
        model_scores: dict[str, float],
        was_true_positive: Optional[bool] = None,
        timestamp: Optional[str] = None,
    ):
        """Record a prediction for later evaluation."""
        self._predictions.append({
            "alert_id": alert_id,
            "composite_score": composite_score,
            "model_scores": model_scores,
            "was_true_positive": was_true_positive,
            "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
        })

    def evaluate(self, threshold: float = 5.0) -> dict:
        """Compute comprehensive evaluation metrics at a given threshold."""
        labeled = [p for p in self._predictions if p["was_true_positive"] is not None]
        if not labeled:
            return self._empty_metrics()

        tp = sum(1 for p in labeled if p["composite_score"] >= threshold and p["was_true_positive"])
        fp = sum(1 for p in labeled if p["composite_score"] >= threshold and not p["was_true_positive"])
        tn = sum(1 for p in labeled if p["composite_score"] < threshold and not p["was_true_positive"])
        fn = sum(1 for p in labeled if p["composite_score"] < threshold and p["was_true_positive"])

        precision = tp / max(tp + fp, 1)
        recall = tp / max(tp + fn, 1)
        f1 = 2 * precision * recall / max(precision + recall, 1e-10)
        accuracy = (tp + tn) / max(len(labeled), 1)

        # Matthews Correlation Coefficient
        mcc_num = (tp * tn) - (fp * fn)
        mcc_den = math.sqrt(max((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn), 1))
        mcc = mcc_num / mcc_den if mcc_den > 0 else 0

        # Specificity
        specificity = tn / max(tn + fp, 1)

        # False Positive Rate
        fpr = fp / max(fp + tn, 1)

        # AUC approximation (trapezoidal rule with threshold sweep)
        auc = self._compute_auc()

        # Calibration (ECE)
        ece = self._compute_ece(threshold)

        return {
            "threshold": threshold,
            "total_labeled": len(labeled),
            "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "accuracy": round(accuracy, 4),
            "mcc": round(mcc, 4),
            "specificity": round(specificity, 4),
            "false_positive_rate": round(fpr, 4),
            "auc_roc": round(auc, 4),
            "calibration_error": round(ece, 4),
            "true_positives": tp,
            "false_positives": fp,
            "true_negatives": tn,
            "false_negatives": fn,
        }

    def evaluate_at_thresholds(self, thresholds: list[float] = None) -> list[dict]:
        """Evaluate at multiple thresholds to find optimal operating point."""
        if thresholds is None:
            thresholds = [2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0]

        results = []
        for t in thresholds:
            metrics = self.evaluate(t)
            metrics["threshold"] = t
            results.append(metrics)

        return results

    def find_optimal_threshold(self) -> dict:
        """Find the threshold that maximizes F1 score."""
        best_f1 = 0
        best_threshold = 5.0
        best_metrics = {}

        for t in [x * 0.5 for x in range(2, 20)]:  # 1.0 to 9.5 in 0.5 steps
            metrics = self.evaluate(t)
            if metrics["f1_score"] > best_f1:
                best_f1 = metrics["f1_score"]
                best_threshold = t
                best_metrics = metrics

        return {
            "optimal_threshold": best_threshold,
            "best_f1": best_f1,
            "metrics_at_optimal": best_metrics,
        }

    def model_contribution_analysis(self) -> dict:
        """Analyze how each model contributes to final predictions."""
        if not self._predictions:
            return {}

        model_stats = defaultdict(lambda: {"scores": [], "aligned_tp": 0, "aligned_fp": 0, "total": 0})

        for p in self._predictions:
            if p["was_true_positive"] is None:
                continue
            for model_name, score in p["model_scores"].items():
                ms = model_stats[model_name]
                ms["scores"].append(score)
                ms["total"] += 1
                # Did this model's score direction match the truth?
                model_says_threat = score > 0.5
                if model_says_threat == p["was_true_positive"]:
                    if p["was_true_positive"]:
                        ms["aligned_tp"] += 1
                    else:
                        ms["aligned_fp"] += 1

        results = {}
        for name, ms in model_stats.items():
            avg_score = sum(ms["scores"]) / max(len(ms["scores"]), 1)
            accuracy = (ms["aligned_tp"] + ms["aligned_fp"]) / max(ms["total"], 1)
            results[name] = {
                "avg_score": round(avg_score, 4),
                "accuracy": round(accuracy, 4),
                "total_predictions": ms["total"],
                "correct_predictions": ms["aligned_tp"] + ms["aligned_fp"],
                "score_std": round(self._std(ms["scores"]), 4),
            }

        return results

    def ablation_study(self) -> dict:
        """What happens when you remove each model from the ensemble?"""
        if not self._predictions:
            return {}

        # Full ensemble performance
        full_metrics = self.evaluate()
        full_f1 = full_metrics["f1_score"]

        ablation_results = {"full_ensemble": full_f1}

        # Get all model names
        all_models = set()
        for p in self._predictions:
            all_models.update(p["model_scores"].keys())

        # For each model, compute score without it
        for excluded in all_models:
            scores_without = []
            for p in self._predictions:
                remaining = {k: v for k, v in p["model_scores"].items() if k != excluded}
                if remaining:
                    # Recompute composite as weighted average
                    total_weight = len(remaining)
                    composite = sum(remaining.values()) / total_weight * 10
                    scores_without.append({
                        "composite_score": min(10.0, composite),
                        "was_true_positive": p["was_true_positive"],
                    })

            # Evaluate
            labeled = [s for s in scores_without if s["was_true_positive"] is not None]
            if not labeled:
                continue

            threshold = 5.0
            tp = sum(1 for s in labeled if s["composite_score"] >= threshold and s["was_true_positive"])
            fp = sum(1 for s in labeled if s["composite_score"] >= threshold and not s["was_true_positive"])
            fn = sum(1 for s in labeled if s["composite_score"] < threshold and s["was_true_positive"])

            precision = tp / max(tp + fp, 1)
            recall = tp / max(tp + fn, 1)
            f1 = 2 * precision * recall / max(precision + recall, 1e-10)

            ablation_results[f"without_{excluded}"] = {
                "f1_score": round(f1, 4),
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "impact": round(full_f1 - f1, 4),
            }

        return ablation_results

    def performance_over_time(self, window: int = 50) -> dict:
        """Compute rolling performance metrics over time."""
        if len(self._predictions) < window:
            return {"message": f"Need at least {window} labeled predictions"}

        labeled = [p for p in self._predictions if p["was_true_positive"] is not None]
        if len(labeled) < window:
            return {"message": f"Need at least {window} labeled predictions"}

        rolling_metrics = []
        for i in range(window, len(labeled) + 1):
            window_data = labeled[i - window:i]
            tp = sum(1 for p in window_data if p["composite_score"] >= 5.0 and p["was_true_positive"])
            fp = sum(1 for p in window_data if p["composite_score"] >= 5.0 and not p["was_true_positive"])
            fn = sum(1 for p in window_data if p["composite_score"] < 5.0 and p["was_true_positive"])

            precision = tp / max(tp + fp, 1)
            recall = tp / max(tp + fn, 1)
            f1 = 2 * precision * recall / max(precision + recall, 1e-10)

            rolling_metrics.append({
                "window_end": i,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1_score": round(f1, 4),
            })

        # Trend (improving, stable, degrading)
        if len(rolling_metrics) >= 2:
            recent_f1 = rolling_metrics[-1]["f1_score"]
            early_f1 = rolling_metrics[0]["f1_score"]
            if recent_f1 > early_f1 + 0.05:
                trend = "improving"
            elif recent_f1 < early_f1 - 0.05:
                trend = "degrading"
            else:
                trend = "stable"
        else:
            trend = "insufficient_data"

        return {
            "total_windows": len(rolling_metrics),
            "window_size": window,
            "trend": trend,
            "earliest_f1": rolling_metrics[0]["f1_score"] if rolling_metrics else None,
            "latest_f1": rolling_metrics[-1]["f1_score"] if rolling_metrics else None,
            "metrics": rolling_metrics[-10:],  # Last 10 windows
        }

    def get_summary(self) -> dict:
        """Get a comprehensive evaluation summary."""
        metrics = self.evaluate()
        optimal = self.find_optimal_threshold()
        model_contrib = self.model_contribution_analysis()
        ablation = self.ablation_study()

        return {
            "current_metrics": metrics,
            "optimal_threshold": optimal,
            "model_contributions": model_contrib,
            "ablation_study": ablation,
            "total_predictions": len(self._predictions),
            "labeled_predictions": sum(1 for p in self._predictions if p["was_true_positive"] is not None),
        }

    #  Internal 

    def _compute_auc(self) -> float:
        """Compute AUC using threshold sweep (approximation)."""
        labeled = [p for p in self._predictions if p["was_true_positive"] is not None]
        if not labeled:
            return 0.5

        thresholds = [x * 0.5 for x in range(0, 21)]  # 0 to 10
        tpr_list = []
        fpr_list = []

        for t in thresholds:
            tp = sum(1 for p in labeled if p["composite_score"] >= t and p["was_true_positive"])
            fp = sum(1 for p in labeled if p["composite_score"] >= t and not p["was_true_positive"])
            fn = sum(1 for p in labeled if p["composite_score"] < t and p["was_true_positive"])
            tn = sum(1 for p in labeled if p["composite_score"] < t and not p["was_true_positive"])

            tpr = tp / max(tp + fn, 1)
            fpr = fp / max(fp + tn, 1)
            tpr_list.append(tpr)
            fpr_list.append(fpr)

        # Sort by FPR for trapezoidal rule
        points = sorted(zip(fpr_list, tpr_list))
        auc = 0
        for i in range(1, len(points)):
            auc += (points[i][0] - points[i - 1][0]) * (points[i][1] + points[i - 1][1]) / 2

        return max(0.0, min(1.0, auc))

    def _compute_ece(self, threshold: float = 5.0) -> float:
        """Expected Calibration Error."""
        labeled = [p for p in self._predictions if p["was_true_positive"] is not None]
        if not labeled:
            return 0.0

        n_bins = 10
        bins = defaultdict(lambda: {"count": 0, "correct": 0})

        for p in labeled:
            bin_idx = min(int(p["composite_score"] / 10 * n_bins), n_bins - 1)
            bins[bin_idx]["count"] += 1
            predicted_threat = p["composite_score"] >= threshold
            if predicted_threat == p["was_true_positive"]:
                bins[bin_idx]["correct"] += 1

        total = len(labeled)
        ece = 0.0
        for i in range(n_bins):
            if bins[i]["count"] > 0:
                bin_conf = (i + 0.5) / n_bins
                bin_acc = bins[i]["correct"] / bins[i]["count"]
                bin_frac = bins[i]["count"] / total
                ece += abs(bin_acc - bin_conf) * bin_frac

        return ece

    def _std(self, values: list[float]) -> float:
        """Standard deviation."""
        if len(values) < 2:
            return 0.0
        mean = sum(values) / len(values)
        variance = sum((x - mean) ** 2 for x in values) / (len(values) - 1)
        return math.sqrt(variance)

    def _empty_metrics(self) -> dict:
        return {
            "threshold": 5.0,
            "total_labeled": 0,
            "confusion_matrix": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
            "precision": 0.0,
            "recall": 0.0,
            "f1_score": 0.0,
            "accuracy": 0.0,
            "mcc": 0.0,
            "specificity": 0.0,
            "false_positive_rate": 0.0,
            "auc_roc": 0.5,
            "calibration_error": 0.0,
        }
