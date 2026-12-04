"""ShadowTrace Phase 6 — Deep Learning Module, Integrity Verification, and Training Scripts."""

from __future__ import annotations

from .features import (
    FEATURE_DIM,
    FEATURE_NAMES,
    extract_features_from_bytes,
    extract_file_features,
    heuristic_baseline_score,
    validate_feature_vector,
)
from .inference import InferenceResult, ShadowTraceDLInference
from .metrics import ClassificationMetrics, compute_classification_metrics
from .model_io import (
    MODEL_SCHEMA_VERSION,
    ModelIntegrityError,
    ModelManifest,
    compute_file_sha256,
    load_verified_model,
    save_versioned_model,
)
from .train import TrainingSummary, train_and_export_model

__all__ = [
    "ClassificationMetrics",
    "FEATURE_DIM",
    "FEATURE_NAMES",
    "InferenceResult",
    "MODEL_SCHEMA_VERSION",
    "ModelIntegrityError",
    "ModelManifest",
    "ShadowTraceDLInference",
    "TrainingSummary",
    "compute_classification_metrics",
    "compute_file_sha256",
    "extract_features_from_bytes",
    "extract_file_features",
    "heuristic_baseline_score",
    "load_verified_model",
    "save_versioned_model",
    "train_and_export_model",
    "validate_feature_vector",
]
