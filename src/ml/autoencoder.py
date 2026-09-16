"""Autoencoder Analyzer — PCA-based anomaly detection.

Uses PCA reconstruction error as a proxy for autoencoder reconstruction.
This is mathematically equivalent to a linear autoencoder but computationally
much faster (no iterative gradient descent needed).

The approach:
  1. Fit PCA on normal traffic features
  2. Project each alert to low-dimensional space
  3. Reconstruct and measure reconstruction error
  4. High reconstruction error = anomalous

Architecture:
  Input (n features) -> PCA -> Latent (k components) -> Inverse PCA -> Output
  Reconstruction error = MSE(input, output)
  Anomaly threshold = mean + 3 * std_dev of training errors
"""

from __future__ import annotations

import math
from typing import Optional

import numpy as np
import logging
logger = logging.getLogger(__name__)


class PCAAutoencoder:
    """PCA-based autoencoder for fast anomaly detection.

    Equivalent to a linear autoencoder but uses exact PCA decomposition
    instead of iterative gradient descent.
    """

    def __init__(self, n_components: int = 4, contamination: float = 0.05):
        self.n_components = n_components
        self.contamination = contamination

        self._mean: Optional[np.ndarray] = None
        self._std: Optional[np.ndarray] = None
        self._components: Optional[np.ndarray] = None  # (n_components, n_features)
        self._singular_values: Optional[np.ndarray] = None
        self._threshold = 0.0
        self._trained = False
        self._train_errors: list[float] = []

    def fit(self, X: np.ndarray) -> "PCAAutoencoder":
        """Fit PCA on training data.

        X: shape (n_samples, n_features)
        """
        n, d = X.shape

        # Normalize
        self._mean = X.mean(axis=0)
        self._std = X.std(axis=0) + 1e-8
        X_norm = (X - self._mean) / self._std

        # Centered data
        X_centered = X_norm - X_norm.mean(axis=0)

        # SVD for PCA
        n_comp = min(self.n_components, min(n, d) - 1)
        U, S, Vt = np.linalg.svd(X_centered, full_matrices=False)

        self._components = Vt[:n_comp]  # (n_comp, d)
        self._singular_values = S[:n_comp]

        # Compute reconstruction errors on training data
        errors = self._reconstruction_errors(X_norm)
        self._train_errors = errors.tolist()

        # Set threshold: mean + 3 * std
        self._threshold = float(np.mean(errors) + 3 * np.std(errors))
        self._trained = True

        return self

    def score(self, X: np.ndarray) -> np.ndarray:
        """Compute anomaly scores for each sample.

        Returns array of scores in [0, 1] where 1 = most anomalous.
        """
        if not self._trained:
            return np.full(len(X), 0.5)

        X_norm = (X - self._mean) / self._std
        errors = self._reconstruction_errors(X_norm)

        # Normalize to [0, 1] using sigmoid around threshold
        scores = 1.0 / (1.0 + np.exp(-(errors - self._threshold) / (self._threshold + 1e-8)))
        return scores

    def _reconstruction_errors(self, X_norm: np.ndarray) -> np.ndarray:
        """Compute per-sample reconstruction error."""
        # Project to latent space
        X_centered = X_norm - X_norm.mean(axis=0)
        latent = X_centered @ self._components.T  # (n, n_comp)

        # Reconstruct
        reconstructed = latent @ self._components  # (n, d)

        # MSE per sample
        errors = np.mean((X_norm - reconstructed) ** 2, axis=1)
        return errors

    @property
    def is_trained(self) -> bool:
        return self._trained

    @property
    def threshold(self) -> float:
        return self._threshold

    @property
    def explained_variance_ratio(self) -> Optional[float]:
        if not self._trained:
            return None
        total_var = np.sum(self._singular_values ** 2)
        return float(np.sum(self._singular_values[:self.n_components] ** 2) / total_var)


class AutoencoderDetector:
    """Wraps PCAAutoencoder for use in the anomaly detection pipeline."""

    def __init__(
        self,
        input_dim: int = 11,
        min_samples: int = 50,
        retrain_every: int = 200,
    ):
        self.input_dim = input_dim
        self.min_samples = min_samples
        self.retrain_every = retrain_every

        self._model = PCAAutoencoder(n_components=min(4, input_dim - 1))
        self._buffer: list[list[float]] = []
        self._max_buffer = 2000
        self._sample_count = 0
        self._last_retrain = 0

    def observe_and_score(self, features: list[float]) -> tuple[float, bool]:
        """Record features and return (anomaly_score, was_retrained).

        Score is in [0, 1] where 1 = most anomalous.
        """
        self._buffer.append(features)
        if len(self._buffer) > self._max_buffer:
            self._buffer = self._buffer[-self._max_buffer:]

        self._sample_count += 1

        # Try to score with existing model
        if self._model.is_trained:
            X = np.array([features])
            score = float(self._model.score(X)[0])
            # Periodic retrain
            if self._sample_count - self._last_retrain >= self.retrain_every:
                self._retrain()
                return score, True
            return score, False

        # Not yet trained — buffer and try to train
        if len(self._buffer) >= self.min_samples:
            self._retrain()
            return 0.5, True

        return 0.5, False

    def _retrain(self):
        """Retrain the autoencoder on accumulated data."""
        X = np.array(self._buffer)
        try:
            self._model.fit(X)
            self._last_retrain = self._sample_count
        except Exception as exc:
            logger.error(f"Error in autoencoder: {exc}")
            pass  # Keep using the old model

    @property
    def is_trained(self) -> bool:
        return self._model.is_trained

    def get_stats(self) -> dict:
        return {
            "trained": self._model.is_trained,
            "buffer_size": len(self._buffer),
            "sample_count": self._sample_count,
            "threshold": round(self._model.threshold, 6) if self._model.is_trained else None,
            "explained_variance": round(self._model.explained_variance_ratio, 3) if self._model.is_trained else None,
        }
