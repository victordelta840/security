"""Resilient deep-learning inference engine with shape validation & heuristic fallback (Rule G).

Guarantees:
- Verifies model version and SHA-256 integrity at load time.
- Validates feature vector shape (`FEATURE_DIM == 12`) and finite values at inference time.
- Applies exact training-only standardization `(x - mean) / std`.
- Automatically falls back to deterministic heuristic scoring if the model file is
  missing, tampered, corrupt, or encounters any runtime error — never crashes.
"""

from __future__ import annotations

import logging
import math
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Sequence

from .features import (
    FEATURE_DIM,
    extract_file_features,
    heuristic_baseline_score,
    validate_feature_vector,
)
from .model_io import MLPWeights, ModelIntegrityError, ModelManifest, load_verified_model

logger = logging.getLogger("shadowtrace.dl.inference")


@dataclass(frozen=True, slots=True)
class InferenceResult:
    """Prediction output indicating whether verified DL or heuristic fallback ran."""

    probability: float
    used_fallback: bool
    model_version: Optional[str] = None
    fallback_reason: Optional[str] = None


def _sigmoid(z: float) -> float:
    if z >= 0.0:
        ez = math.exp(-min(z, 60.0))
        return 1.0 / (1.0 + ez)
    ez = math.exp(max(z, -60.0))
    return ez / (1.0 + ez)


def _forward_mlp(x_scaled: Sequence[float], weights: MLPWeights) -> float:
    """Exact deterministic forward pass (Linear->ReLU -> Linear->ReLU -> Linear->Sigmoid)."""
    h1 = [
        max(0.0, sum(w * x for w, x in zip(row, x_scaled)) + b)
        for row, b in zip(weights.w1, weights.b1)
    ]
    h2 = [
        max(0.0, sum(w * a for w, a in zip(row, h1)) + b)
        for row, b in zip(weights.w2, weights.b2)
    ]
    logit = sum(w * a for w, a in zip(weights.w3[0], h2)) + weights.b3[0]
    prob = _sigmoid(logit)
    if math.isnan(prob) or math.isinf(prob):
        raise ValueError("Model forward pass produced NaN/Inf output.")
    return round(max(0.0, min(1.0, prob)), 4)


class ShadowTraceDLInference:
    """Thread-safe verified MLP inference engine with automatic heuristic fallback."""

    def __init__(self, manifest_path: Optional[str | Path] = None) -> None:
        self._lock = threading.RLock()
        self._manifest: Optional[ModelManifest] = None
        self._weights: Optional[MLPWeights] = None
        self._load_error: Optional[str] = None
        if manifest_path is not None:
            self.load_model(manifest_path)

    @property
    def is_model_loaded(self) -> bool:
        with self._lock:
            return self._manifest is not None and self._weights is not None

    @property
    def model_version(self) -> Optional[str]:
        with self._lock:
            return self._manifest.model_version if self._manifest is not None else None

    @property
    def load_error(self) -> Optional[str]:
        with self._lock:
            return self._load_error

    def load_model(self, manifest_path: str | Path) -> bool:
        """Load and SHA-256-verify a versioned model; record error safely on failure."""
        with self._lock:
            try:
                manifest, weights = load_verified_model(manifest_path)
                self._manifest = manifest
                self._weights = weights
                self._load_error = None
                logger.info(
                    "Loaded verified ShadowTrace DL model v%s (sha256=%s..., backend=%s)",
                    manifest.model_version,
                    manifest.weights_sha256[:12],
                    manifest.backend,
                )
                return True
            except (ModelIntegrityError, ValueError, OSError) as exc:
                self._manifest = None
                self._weights = None
                self._load_error = str(exc)
                logger.warning(
                    "DL model load failed (%s); inference will fall back to heuristic scoring.",
                    exc,
                )
                return False

    def predict_features(self, features: Sequence[float]) -> InferenceResult:
        """Validate input shape, preprocess, and run verified DL or heuristic fallback."""
        try:
            validated = validate_feature_vector(features, expected_dim=FEATURE_DIM)
        except ValueError as exc:
            logger.warning("Invalid DL feature input (%s); returning conservative fallback.", exc)
            return InferenceResult(
                probability=0.5,
                used_fallback=True,
                model_version=self.model_version,
                fallback_reason=f"Invalid input shape/values: {exc}",
            )

        with self._lock:
            manifest = self._manifest
            weights = self._weights
            load_err = self._load_error

        if manifest is None or weights is None:
            score = heuristic_baseline_score(validated)
            return InferenceResult(
                probability=score,
                used_fallback=True,
                model_version=None,
                fallback_reason=load_err or "No verified DL model loaded; using heuristic baseline.",
            )

        try:
            scaled = [
                (x - m) / s
                for x, m, s in zip(validated, manifest.scaler_mean, manifest.scaler_std)
            ]
            prob = _forward_mlp(scaled, weights)
            return InferenceResult(
                probability=prob,
                used_fallback=False,
                model_version=manifest.model_version,
                fallback_reason=None,
            )
        except (ValueError, TypeError, ArithmeticError) as exc:
            logger.warning("DL forward pass failed (%s); falling back to heuristic scoring.", exc)
            return InferenceResult(
                probability=heuristic_baseline_score(validated),
                used_fallback=True,
                model_version=manifest.model_version,
                fallback_reason=f"Inference runtime fallback: {exc}",
            )

    def predict_file(self, file_path: str | Path) -> InferenceResult:
        """Statically extract chunked features from a file and run verified inference."""
        try:
            features = extract_file_features(file_path)
        except (FileNotFoundError, PermissionError, OSError, ValueError) as exc:
            logger.warning("Feature extraction failed for %s (%s); safe fallback.", file_path, exc)
            return InferenceResult(
                probability=0.0,
                used_fallback=True,
                model_version=self.model_version,
                fallback_reason=f"Could not read file for feature extraction: {exc}",
            )
        return self.predict_features(features)
