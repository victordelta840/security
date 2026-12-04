"""Versioned model persistence and SHA-256 integrity verification (Rule G).

Security & reliability guarantees:
- Every exported model writes a versioned JSON manifest containing the exact
  SHA-256 hash of the weights file, `schema_version`, `model_version`,
  `input_dim`, `hidden_dims`, training-only scaler parameters, and held-out
  test metrics.
- At load time, `load_verified_model` checks the SHA-256 hash BEFORE reading
  weights and validates every layer matrix dimension strictly.
- Never calls unsafe `pickle.load` or `torch.load(..., weights_only=False)`.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ..core.exceptions import ShadowTraceError
from .features import FEATURE_DIM

MODEL_SCHEMA_VERSION = "1.0.0"


class ModelIntegrityError(ShadowTraceError):
    """Raised when a model manifest or weights artifact is missing, corrupt, or tampered."""


@dataclass(slots=True)
class ModelManifest:
    """Versioned metadata + SHA-256 checksum + preprocessing parameters."""

    schema_version: str
    model_version: str
    backend: str  # "pytorch" | "stdlib-mlp"
    input_dim: int
    hidden_dims: list[int]
    weights_filename: str
    weights_sha256: str
    scaler_mean: list[float]
    scaler_std: list[float]
    threshold: float
    seed: int
    trained_at: str
    test_metrics: dict[str, float | int]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Any) -> ModelManifest:
        if not isinstance(raw, dict):
            raise ModelIntegrityError("Model manifest must be a JSON object.")
        required = (
            "schema_version",
            "model_version",
            "backend",
            "input_dim",
            "hidden_dims",
            "weights_filename",
            "weights_sha256",
            "scaler_mean",
            "scaler_std",
            "threshold",
            "seed",
            "trained_at",
            "test_metrics",
        )
        for key in required:
            if key not in raw:
                raise ModelIntegrityError(f"Model manifest missing required field '{key}'.")

        schema_ver = str(raw["schema_version"])
        if schema_ver != MODEL_SCHEMA_VERSION:
            raise ModelIntegrityError(
                f"Incompatible model schema_version '{schema_ver}'; expected '{MODEL_SCHEMA_VERSION}'."
            )

        input_dim = int(raw["input_dim"])
        if input_dim != FEATURE_DIM:
            raise ModelIntegrityError(
                f"Model input_dim mismatch: manifest has {input_dim}, expected {FEATURE_DIM}."
            )

        hidden_dims = [int(h) for h in raw["hidden_dims"]]
        if len(hidden_dims) != 2 or any(h <= 0 for h in hidden_dims):
            raise ModelIntegrityError(f"Invalid hidden_dims in manifest: {hidden_dims!r}.")

        mean = [float(x) for x in raw["scaler_mean"]]
        std = [float(x) for x in raw["scaler_std"]]
        if len(mean) != input_dim or len(std) != input_dim:
            raise ModelIntegrityError("Scaler mean/std dimensions do not match input_dim.")
        if any(math.isnan(x) or math.isinf(x) for x in mean + std) or any(s <= 0.0 for s in std):
            raise ModelIntegrityError("Scaler parameters contain NaN, Inf, or non-positive std.")

        weights_name = str(raw["weights_filename"]).strip()
        if not weights_name or "/" in weights_name or "\\" in weights_name or ".." in weights_name:
            raise ModelIntegrityError("Invalid weights_filename in model manifest.")

        return cls(
            schema_version=schema_ver,
            model_version=str(raw["model_version"]),
            backend=str(raw["backend"]),
            input_dim=input_dim,
            hidden_dims=hidden_dims,
            weights_filename=weights_name,
            weights_sha256=str(raw["weights_sha256"]).lower(),
            scaler_mean=mean,
            scaler_std=std,
            threshold=float(raw["threshold"]),
            seed=int(raw["seed"]),
            trained_at=str(raw["trained_at"]),
            test_metrics=dict(raw["test_metrics"]),
        )


@dataclass(slots=True)
class MLPWeights:
    """Strictly validated 3-layer MLP weight matrices (input -> h1 -> h2 -> 1)."""

    w1: list[list[float]]  # shape [h1][input_dim]
    b1: list[float]        # shape [h1]
    w2: list[list[float]]  # shape [h2][h1]
    b2: list[float]        # shape [h2]
    w3: list[list[float]]  # shape [1][h2]
    b3: list[float]        # shape [1]

    def to_dict(self) -> dict[str, Any]:
        return {
            "w1": self.w1,
            "b1": self.b1,
            "w2": self.w2,
            "b2": self.b2,
            "w3": self.w3,
            "b3": self.b3,
        }

    @classmethod
    def from_dict_validated(
        cls,
        raw: Any,
        *,
        input_dim: int,
        hidden_dims: list[int],
    ) -> MLPWeights:
        if not isinstance(raw, dict):
            raise ModelIntegrityError("Weights payload must be a JSON object.")
        h1, h2 = hidden_dims

        def _check_matrix(name: str, rows: int, cols: int) -> list[list[float]]:
            mat = raw.get(name)
            if not isinstance(mat, list) or len(mat) != rows:
                raise ModelIntegrityError(f"Weight matrix '{name}' has invalid row count (expected {rows}).")
            out: list[list[float]] = []
            for r in mat:
                if not isinstance(r, list) or len(r) != cols:
                    raise ModelIntegrityError(f"Weight matrix '{name}' has invalid column count (expected {cols}).")
                row_vals = [float(v) for v in r]
                if any(math.isnan(v) or math.isinf(v) for v in row_vals):
                    raise ModelIntegrityError(f"Weight matrix '{name}' contains NaN or Inf.")
                out.append(row_vals)
            return out

        def _check_vec(name: str, length: int) -> list[float]:
            vec = raw.get(name)
            if not isinstance(vec, list) or len(vec) != length:
                raise ModelIntegrityError(f"Bias vector '{name}' has invalid length (expected {length}).")
            vals = [float(v) for v in vec]
            if any(math.isnan(v) or math.isinf(v) for v in vals):
                raise ModelIntegrityError(f"Bias vector '{name}' contains NaN or Inf.")
            return vals

        return cls(
            w1=_check_matrix("w1", h1, input_dim),
            b1=_check_vec("b1", h1),
            w2=_check_matrix("w2", h2, h1),
            b2=_check_vec("b2", h2),
            w3=_check_matrix("w3", 1, h2),
            b3=_check_vec("b3", 1),
        )


def compute_file_sha256(file_path: Path) -> str:
    """Compute SHA-256 digest of a model artifact in 64 KiB streaming chunks."""
    hasher = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(65_536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def save_versioned_model(
    output_dir: str | Path,
    *,
    model_version: str,
    backend: str,
    weights: MLPWeights,
    input_dim: int,
    hidden_dims: list[int],
    scaler_mean: list[float],
    scaler_std: list[float],
    threshold: float,
    seed: int,
    trained_at: str,
    test_metrics: dict[str, float | int],
) -> tuple[Path, Path, ModelManifest]:
    """Atomically write versioned weights JSON + SHA-256 verified manifest JSON."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_ver = "".join(c if (c.isalnum() or c in "._-") else "_" for c in model_version.strip())
    if not safe_ver:
        raise ValueError("model_version must be non-empty.")

    weights_filename = f"shadowtrace_mlp_v{safe_ver}.weights.json"
    manifest_filename = f"shadowtrace_mlp_v{safe_ver}.manifest.json"
    weights_path = out_dir / weights_filename
    manifest_path = out_dir / manifest_filename

    tmp_weights = out_dir / f".{weights_filename}.tmp"
    tmp_weights.write_text(json.dumps(weights.to_dict(), separators=(",", ":")), encoding="utf-8")
    os.replace(tmp_weights, weights_path)

    weights_sha256 = compute_file_sha256(weights_path)
    manifest = ModelManifest(
        schema_version=MODEL_SCHEMA_VERSION,
        model_version=safe_ver,
        backend=backend,
        input_dim=input_dim,
        hidden_dims=list(hidden_dims),
        weights_filename=weights_filename,
        weights_sha256=weights_sha256,
        scaler_mean=list(scaler_mean),
        scaler_std=list(scaler_std),
        threshold=float(threshold),
        seed=int(seed),
        trained_at=trained_at,
        test_metrics=dict(test_metrics),
    )

    tmp_manifest = out_dir / f".{manifest_filename}.tmp"
    tmp_manifest.write_text(json.dumps(manifest.to_dict(), indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_manifest, manifest_path)
    return manifest_path, weights_path, manifest


def load_verified_model(manifest_path: str | Path) -> tuple[ModelManifest, MLPWeights]:
    """Load a versioned model after strictly verifying its SHA-256 hash and layer shapes."""
    mpath = Path(manifest_path)
    if not mpath.exists():
        raise ModelIntegrityError(f"Model manifest not found at '{mpath}'.")

    try:
        raw_manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        raise ModelIntegrityError(
            "Model manifest is corrupted or unreadable.",
            technical_detail=str(exc),
        ) from exc

    manifest = ModelManifest.from_dict(raw_manifest)
    wpath = mpath.parent / manifest.weights_filename
    if not wpath.exists():
        raise ModelIntegrityError(f"Model weights file missing: '{wpath.name}'.")

    actual_sha = compute_file_sha256(wpath)
    if actual_sha != manifest.weights_sha256:
        raise ModelIntegrityError(
            f"Model integrity check FAILED (SHA-256 mismatch for '{wpath.name}').",
            technical_detail=f"expected={manifest.weights_sha256}, actual={actual_sha}",
        )

    try:
        raw_weights = json.loads(wpath.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        raise ModelIntegrityError(
            "Model weights file is corrupted JSON.",
            technical_detail=str(exc),
        ) from exc

    weights = MLPWeights.from_dict_validated(
        raw_weights,
        input_dim=manifest.input_dim,
        hidden_dims=manifest.hidden_dims,
    )
    return manifest, weights
