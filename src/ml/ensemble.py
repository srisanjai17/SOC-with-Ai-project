"""Meta-Model Ensemble — combines multiple AI models into a single prediction.

Combines outputs from:
  1. Isolation Forest (anomaly detection)
  2. Autoencoder / PCA (reconstruction error)
  3. NLP Threat Classifier (text analysis)
  4. User Behavior Profiler (deviation from baseline)
  5. IP/Domain Reputation (threat intelligence)
  6. Historical Risk (past incident patterns)

The ensemble uses a weighted voting scheme with adaptive weights that
are updated by the reinforcement learning component based on analyst
feedback.

Architecture:
  Each model produces a score in [0, 1].
  The meta-model computes: composite = Σ(weight_i * score_i)
  Weights are normalized and adapt over time.
"""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Optional

import numpy as np


class ModelOutput:
    """Output from a single model in the ensemble."""

    def __init__(
        self,
        model_name: str,
        score: float,
        confidence: float = 1.0,
        metadata: Optional[dict] = None,
    ):
        self.model_name = model_name
        self.score = float(score)  # 0.0 = normal, 1.0 = threat
        self.confidence = float(confidence)  # How confident the model is
        self.metadata = metadata or {}


class EnsembleMetaModel:
    """Combine multiple model outputs into a single threat prediction.

    Uses weighted averaging with adaptive weights.
    """

    # Default weights (will be adapted by RL)
    DEFAULT_WEIGHTS = {
        "isolation_forest": 0.20,
        "autoencoder": 0.15,
        "nlp_classifier": 0.20,
        "behavior_profiler": 0.15,
        "ip_reputation": 0.15,
        "historical_risk": 0.10,
        "confidence_score": 0.05,
    }

    def __init__(self):
        self._weights = dict(self.DEFAULT_WEIGHTS)
        self._model_performance: dict[str, dict] = defaultdict(lambda: {
            "correct": 0, "total": 0, "avg_score": 0.0
        })
        self._prediction_history: list[dict] = []
        self._ensemble_count = 0

    def predict(self, model_outputs) -> dict:
        """Combine model outputs into a single prediction.

        Args:
            model_outputs: list of ModelOutput from each model,
                          OR a dict with model_name/score/confidence keys.

        Returns:
            dict with:
              - composite_score: 0-10 final score
              - model_scores: individual model contributions
              - weights_used: weights used for this prediction
              - confidence: ensemble confidence
              - agreement: how much models agree (0-1)
        """
        # Accept dict input and convert to ModelOutput list
        if isinstance(model_outputs, dict):
            mo = model_outputs
            model_outputs = [ModelOutput(
                model_name=mo.get("model_name", "unknown"),
                score=mo.get("anomaly_score", mo.get("score", 0.5)),
                confidence=mo.get("confidence", 0.8),
            )]
        if not model_outputs:
            return {"composite_score": 0.0, "model_scores": {}, "weights_used": {}, "confidence": 0.0, "agreement": 0.0}

        # Normalize weights for available models
        available = {o.model_name: o for o in model_outputs}
        active_weights = {k: v for k, v in self._weights.items() if k in available}
        total_weight = sum(active_weights.values())
        if total_weight > 0:
            normalized = {k: v / total_weight for k, v in active_weights.items()}
        else:
            normalized = {k: 1.0 / len(available) for k in available}

        # Compute weighted score
        weighted_sum = 0.0
        confidence_sum = 0.0
        model_scores = {}

        for name, output in available.items():
            w = normalized.get(name, 0.0)
            weighted_contribution = w * output.score * output.confidence
            weighted_sum += weighted_contribution
            confidence_sum += output.confidence
            model_scores[name] = {
                "score": round(output.score, 3),
                "weight": round(w, 3),
                "contribution": round(weighted_contribution, 3),
                "confidence": round(output.confidence, 3),
            }

        # Scale to 0-10
        composite = min(10.0, weighted_sum * 10.0)

        # Ensemble confidence: average of model confidences, penalized by disagreement
        avg_confidence = confidence_sum / max(len(available), 1)
        scores = [o.score for o in model_outputs]
        agreement = 1.0 - (np.std(scores) if len(scores) > 1 else 0.0)
        ensemble_confidence = avg_confidence * agreement

        self._ensemble_count += 1

        result = {
            "composite_score": round(composite, 2),
            "model_scores": model_scores,
            "weights_used": {k: round(v, 3) for k, v in normalized.items()},
            "confidence": round(ensemble_confidence, 3),
            "agreement": round(float(agreement), 3),
            "num_models": len(available),
        }

        self._prediction_history.append(result)
        return result

    def update_from_feedback(
        self,
        model_outputs: list[ModelOutput],
        was_true_positive: bool,
        learning_rate: float = 0.05,
    ):
        """Update model weights based on analyst feedback.

        Models that contributed to a correct prediction get their weight
        increased. Models that contributed to an incorrect prediction
        get their weight decreased.
        """
        # Determine prediction direction
        composite = sum(o.score * self._weights.get(o.model_name, 0.1) for o in model_outputs)
        predicted_threat = composite > 0.5

        correct = predicted_threat == was_true_positive

        # Update each model's performance
        for output in model_outputs:
            name = output.model_name
            perf = self._model_performance[name]
            perf["total"] += 1

            # Did this model's score align with the correct answer?
            model_aligned = (output.score > 0.5) == was_true_positive
            if model_aligned:
                perf["correct"] += 1
                # Boost weight for correct models
                self._weights[name] = min(0.4, self._weights[name] + learning_rate)
            else:
                # Reduce weight for incorrect models
                self._weights[name] = max(0.03, self._weights[name] - learning_rate * 0.5)

            # Track average score
            perf["avg_score"] = (
                perf["avg_score"] * (perf["total"] - 1) + output.score
            ) / perf["total"]

        # Re-normalize weights
        total = sum(self._weights.values())
        self._weights = {k: v / total for k, v in self._weights.items()}

    def get_weights(self) -> dict:
        return dict(self._weights)

    def get_model_performance(self) -> dict:
        """Get accuracy stats for each model in the ensemble."""
        result = {}
        for name, perf in self._model_performance.items():
            accuracy = perf["correct"] / max(perf["total"], 1)
            result[name] = {
                "accuracy": round(accuracy, 3),
                "total_predictions": perf["total"],
                "correct_predictions": perf["correct"],
                "avg_score": round(perf["avg_score"], 3),
                "current_weight": round(self._weights.get(name, 0), 3),
            }
        return result

    def get_stats(self) -> dict:
        return {
            "ensemble_count": self._ensemble_count,
            "current_weights": self.get_weights(),
            "model_performance": self.get_model_performance(),
            "default_weights": dict(self.DEFAULT_WEIGHTS),
        }


class ReinforcementLearningAdapter:
    """Adaptive learning component that tunes the ensemble based on feedback.

    Implements a simplified multi-armed bandit approach:
    - Each model is a "bandit arm"
    - The RL agent adjusts pull probabilities (weights) based on reward
    - Reward = alignment with analyst feedback
    """

    def __init__(self, ensemble: EnsembleMetaModel):
        self.ensemble = ensemble
        self._feedback_count = 0
        self._accuracy_history: list[float] = []
        self._learning_rate = 0.05
        self._exploration_rate = 0.1  # Chance of trying different weights

    def process_feedback(
        self,
        model_outputs: list[ModelOutput],
        is_true_positive: bool,
    ) -> dict:
        """Process analyst feedback and update the ensemble.

        Returns a summary of what changed.
        """
        self._feedback_count += 1

        # Store current weights for comparison
        old_weights = dict(self.ensemble.get_weights())

        # Update ensemble
        self.ensemble.update_from_feedback(
            model_outputs,
            is_true_positive,
            learning_rate=self._learning_rate,
        )

        new_weights = self.ensemble.get_weights()

        # Calculate weight changes
        weight_changes = {}
        for name in new_weights:
            old = old_weights.get(name, 0)
            new = new_weights[name]
            weight_changes[name] = round(new - old, 4)

        # Track accuracy
        composite = sum(o.score * new_weights.get(o.model_name, 0.1) for o in model_outputs)
        predicted_threat = composite > 0.5
        correct = predicted_threat == is_true_positive
        self._accuracy_history.append(1.0 if correct else 0.0)

        # Adaptive learning rate: decrease as we get more feedback
        if self._feedback_count > 50:
            self._learning_rate = max(0.01, self._learning_rate * 0.99)

        # Occasional exploration (random weight perturbation)
        if self._feedback_count % 20 == 0:
            self._explore()

        return {
            "feedback_count": self._feedback_count,
            "correct": bool(correct),
            "predicted_threat": bool(predicted_threat),
            "actual_threat": bool(is_true_positive),
            "weight_changes": {k: float(v) for k, v in weight_changes.items()},
            "learning_rate": float(round(self._learning_rate, 4)),
            "recent_accuracy": float(round(
                sum(self._accuracy_history[-50:]) / max(len(self._accuracy_history[-50:]), 1), 3
            )),
        }

    def _explore(self):
        """Randomly perturb weights to discover better configurations."""
        import random
        weights = self.ensemble.get_weights()
        # Pick two random models and swap some weight
        names = list(weights.keys())
        if len(names) >= 2:
            i, j = random.sample(range(len(names)), 2)
            delta = 0.02
            weights[names[i]] = max(0.03, weights[names[i]] - delta)
            weights[names[j]] = min(0.4, weights[names[j]] + delta)
            # Re-normalize
            total = sum(weights.values())
            self.ensemble._weights = {k: v / total for k, v in weights.items()}

    def export_state(self) -> dict:
        """Serialize learned RL state for persistence."""
        return {
            "feedback_count": self._feedback_count,
            "accuracy_history": list(self._accuracy_history[-500:]),
            "learning_rate": self._learning_rate,
            "exploration_rate": self._exploration_rate,
        }

    def import_state(self, state: dict):
        """Restore learned RL state from a persisted snapshot."""
        self._feedback_count = int(state.get("feedback_count", 0))
        self._accuracy_history = list(state.get("accuracy_history", []))
        self._learning_rate = float(state.get("learning_rate", self._learning_rate))
        self._exploration_rate = float(state.get("exploration_rate", self._exploration_rate))


    def get_stats(self) -> dict:
        recent_acc = (
            sum(self._accuracy_history[-50:]) / max(len(self._accuracy_history[-50:]), 1)
            if self._accuracy_history else 0
        )
        return {
            "feedback_count": int(self._feedback_count),
            "learning_rate": float(round(self._learning_rate, 4)),
            "exploration_rate": float(self._exploration_rate),
            "recent_accuracy_50": float(round(recent_acc, 3)),
            "total_accuracy": float(round(
                sum(self._accuracy_history) / max(len(self._accuracy_history), 1), 3
            )) if self._accuracy_history else None,
        }


#  Persistence helpers 

def save_ensemble_state(path, ensemble: EnsembleMetaModel,
                        rl_adapter: Optional[ReinforcementLearningAdapter] = None) -> bool:
    """Persist ensemble weights + RL state to disk (best-effort, pickle)."""
    try:
        import pickle
        from pathlib import Path
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        state = {
            "version": 1,
            "ensemble_weights": dict(ensemble.get_weights()),
            "model_performance": {k: dict(v) for k, v in ensemble._model_performance.items()},
            "ensemble_count": ensemble._ensemble_count,
            "rl": rl_adapter.export_state() if rl_adapter else None,
        }
        with open(p, "wb") as f:
            pickle.dump(state, f)
        return True
    except (OSError, pickle.PicklingError, Exception) as exc:
        import logging
        logging.getLogger(__name__).warning("Failed to save ensemble state: %s" % exc)
        return False


def load_ensemble_state(path, ensemble: EnsembleMetaModel,
                        rl_adapter: Optional[ReinforcementLearningAdapter] = None) -> bool:
    """Restore ensemble weights + RL state from disk (best-effort)."""
    try:
        import pickle
        from pathlib import Path
        p = Path(path)
        if not p.exists():
            return False
        with open(p, "rb") as f:
            state = pickle.load(f)
        weights = state.get("ensemble_weights")
        if weights:
            ensemble._weights = {k: float(v) for k, v in weights.items()}
        perf = state.get("model_performance") or {}
        for name, stats in perf.items():
            ensemble._model_performance[name] = {
                "correct": stats.get("correct", 0),
                "total": stats.get("total", 0),
                "avg_score": stats.get("avg_score", 0.0),
            }
        ensemble._ensemble_count = int(state.get("ensemble_count", 0))
        if rl_adapter and state.get("rl"):
            rl_adapter.import_state(state["rl"])
        return True
    except (OSError, pickle.UnpicklingError, EOFError, Exception) as exc:
        import logging
        logging.getLogger(__name__).warning("Failed to load ensemble state: %s" % exc)
        return False
