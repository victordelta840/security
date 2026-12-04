"""Step 10A: ONNX Runtime (CPU) Deep-Learning Adapter for Lightweight Windows EXE Packaging.

Uses `onnxruntime==1.19.2` (CPUExecutionProvider only) instead of bundling full
PyTorch/TensorFlow (~1.5-2.5 GB), keeping the Windows EXE fast and compact.
Falls back seamlessly to ShadowTrace's verified pure-Python MLP/heuristic inference
when `onnxruntime` or an `.onnx` model file is not present.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Optional, Sequence

from ..dl.features import FEATURE_DIM, heuristic_baseline_score, validate_feature_vector
from ..dl.inference import InferenceResult, ShadowTraceDLInference
from ..packaging.runtime_paths import resource_path

logger = logging.getLogger("shadowtrace.dl.onnx")


class OnnxDLInference:
    """Lightweight CPU ONNX Runtime inference wrapper with safe fallback."""

    def __init__(
        self,
        onnx_model_path: Optional[str | Path] = None,
        *,
        fallback_manifest_path: Optional[str | Path] = None,
    ) -> None:
        self._session: Any = None
        self._input_name: Optional[str] = None
        self._backend: str = "heuristic_fallback"
        self._load_error: Optional[str] = None
        self._fallback = ShadowTraceDLInference(manifest_path=fallback_manifest_path)

        resolved_path = (
            resource_path(onnx_model_path)
            if onnx_model_path is not None
            else resource_path("shadowtrace_suite/dl/models/shadowtrace_classifier.onnx")
        )
        self._model_path = resolved_path
        if resolved_path.is_file():
            self.load_onnx(resolved_path)

    @property
    def backend_name(self) -> str:
        return self._backend

    @property
    def is_onnx_loaded(self) -> bool:
        return self._session is not None

    @property
    def load_error(self) -> Optional[str]:
        return self._load_error

    def load_onnx(self, model_path: str | Path) -> bool:
        """Load a CPU-only ONNX Runtime InferenceSession safely."""
        target = Path(model_path)
        if not target.is_file():
            self._load_error = f"ONNX model not found at {target}"
            return False
        try:
            import onnxruntime as ort  # type: ignore[import-not-found]
        except ImportError as exc:
            self._load_error = f"onnxruntime not installed ({exc}); using fallback scorer."
            return False

        try:
            opts = ort.SessionOptions()
            opts.intra_op_num_threads = 2
            opts.inter_op_num_threads = 1
            session = ort.InferenceSession(
                str(target),
                sess_options=opts,
                providers=["CPUExecutionProvider"],
            )
            inputs = session.get_inputs()
            if not inputs:
                raise ValueError("ONNX model defines zero inputs.")
            self._session = session
            self._input_name = inputs[0].name
            self._backend = "onnxruntime_cpu"
            self._load_error = None
            logger.info("Loaded ONNX CPU model '%s' (input=%s).", target.name, self._input_name)
            return True
        except (ValueError, RuntimeError, OSError) as exc:
            self._session = None
            self._input_name = None
            self._load_error = str(exc)
            logger.warning("Failed loading ONNX model '%s' (%s); using fallback.", target, exc)
            return False

    def predict_features(self, features: Sequence[float]) -> InferenceResult:
        """Run CPU ONNX inference when loaded, else fall back cleanly to verified MLP/heuristics."""
        try:
            validated = validate_feature_vector(features, expected_dim=FEATURE_DIM)
        except ValueError as exc:
            return InferenceResult(
                probability=0.0,
                used_fallback=True,
                fallback_reason=f"Invalid feature vector: {exc}",
            )

        if self._session is not None and self._input_name is not None:
            try:
                import numpy as np  # type: ignore[import-not-found]

                arr = np.asarray([validated], dtype=np.float32)
                outputs = self._session.run(None, {self._input_name: arr})
                raw_val = float(outputs[0].reshape(-1)[0])
                prob = round(max(0.0, min(1.0, raw_val)), 4)
                return InferenceResult(
                    probability=prob,
                    used_fallback=False,
                    model_version="onnx-cpu",
                )
            except (ImportError, ValueError, RuntimeError, IndexError, TypeError) as exc:
                logger.warning("ONNX inference error (%s); falling back.", exc)

        if self._fallback.is_model_loaded:
            return self._fallback.predict_features(validated)

        return InferenceResult(
            probability=heuristic_baseline_score(validated),
            used_fallback=True,
            fallback_reason=self._load_error or "ONNX model not bundled; heuristic baseline used.",
        )
