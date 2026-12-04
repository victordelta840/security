"""Step 10A: `--self-test` Diagnostics Runner for Pre-Build and Packaged EXE Verification.

Verifies all 6 mandatory runtime checks safely without crashing:
1. Core & optional imports load (`shadowtrace_suite`, `PySide6`, `onnxruntime`, `anthropic`, `keyring`, voice)
2. DL / ONNX model & inference path loads (or verified fallback succeeds)
3. Config loads & writes cleanly in writable user data dir (NOT Program Files)
4. Microphone detection (gracefully reports missing mic or optional dep without failing headless runs)
5. Quarantine folder writable (safe create/write/remove probe)
6. All registered SVG icons found via `resource_path()` / `IconManager`
"""

from __future__ import annotations

import importlib
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

from ..assets import ICON_REGISTRY, IconManager
from ..config import ConfigManager
from ..dl.features import FEATURE_DIM
from ..dl.onnx_runtime import OnnxDLInference
from .runtime_paths import (
    collect_prebuild_inventory,
    get_default_config_path,
    get_default_log_file,
    get_default_quarantine_dir,
    is_packaged,
    resource_path,
)


@dataclass(frozen=True, slots=True)
class SelfTestCheck:
    name: str
    status: str  # "pass" | "warn" | "fail"
    detail: str


@dataclass(frozen=True, slots=True)
class SelfTestReport:
    ok: bool
    packaged: bool
    checks: tuple[SelfTestCheck, ...] = field(default_factory=tuple)
    inventory: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "packaged": self.packaged,
            "checks": [asdict(c) for c in self.checks],
            "inventory": self.inventory,
        }


def run_self_test(
    *,
    config_path: Optional[Path | str] = None,
    quarantine_dir: Optional[Path | str] = None,
) -> SelfTestReport:
    """Execute the 6 Step 10A self-test checks and return a structured report."""
    checks: list[SelfTestCheck] = []

    # 1. Imports load
    required_modules = (
        "shadowtrace_suite.adapters",
        "shadowtrace_suite.cli.main",
        "shadowtrace_suite.security.policy_engine",
        "shadowtrace_suite.llm_assistant.client",
        "shadowtrace_suite.hardening",
    )
    optional_modules = (
        "PySide6",
        "onnxruntime",
        "anthropic",
        "keyring",
        "speech_recognition",
        "pyttsx3",
    )
    req_failed: list[str] = []
    for mod in required_modules:
        try:
            importlib.import_module(mod)
        except (ImportError, OSError) as exc:
            req_failed.append(f"{mod} ({exc})")

    opt_present: list[str] = []
    opt_missing: list[str] = []
    for mod in optional_modules:
        try:
            importlib.import_module(mod)
            opt_present.append(mod)
        except (ImportError, OSError):
            opt_missing.append(mod)

    if req_failed:
        checks.append(SelfTestCheck("imports", "fail", f"Missing required modules: {', '.join(req_failed)}"))
    else:
        opt_summary = f"Optional loaded: {opt_present or ['none']}; not installed: {opt_missing or ['none']}"
        checks.append(SelfTestCheck("imports", "pass", f"All core modules loaded. {opt_summary}"))

    # 2. DL / ONNX model inference check
    try:
        dl = OnnxDLInference()
        smoke = dl.predict_features([0.1] * FEATURE_DIM)
        if dl.is_onnx_loaded:
            checks.append(
                SelfTestCheck(
                    "model",
                    "pass",
                    f"ONNX Runtime CPU model loaded cleanly (smoke prob={smoke.probability}).",
                )
            )
        else:
            checks.append(
                SelfTestCheck(
                    "model",
                    "warn",
                    f"ONNX model not bundled yet ({dl.load_error or 'using fallback'}); verified fallback scorer OK (prob={smoke.probability}).",
                )
            )
    except (ValueError, RuntimeError, OSError) as exc:
        checks.append(SelfTestCheck("model", "fail", f"Model check failed: {exc}"))

    # 3. Config loads & persists in writable OS user dir (not Program Files)
    cfg_target = Path(config_path) if config_path is not None else get_default_config_path()
    try:
        mgr = ConfigManager(config_path=cfg_target)
        res = mgr.load()
        mgr.save(res.config)
        checks.append(
            SelfTestCheck(
                "config",
                "pass",
                f"Config loaded & saved cleanly at '{cfg_target}' (log path: '{get_default_log_file()}').",
            )
        )
    except (OSError, ValueError) as exc:
        checks.append(SelfTestCheck("config", "fail", f"Config load/write failed at '{cfg_target}': {exc}"))

    # 4. Microphone detection (never crashes when headless or PyAudio absent)
    try:
        import speech_recognition as sr  # type: ignore[import-not-found]

        try:
            mics = sr.Microphone.list_microphone_names()
            if mics:
                checks.append(SelfTestCheck("microphone", "pass", f"Detected {len(mics)} microphone(s)."))
            else:
                checks.append(SelfTestCheck("microphone", "warn", "No active microphone detected (voice input optional)."))
        except (OSError, AttributeError, ImportError) as exc:
            checks.append(
                SelfTestCheck("microphone", "warn", f"Microphone probe unavailable ({type(exc).__name__}); voice falls back cleanly.")
            )
    except ImportError:
        checks.append(
            SelfTestCheck("microphone", "warn", "SpeechRecognition not installed in this environment (optional for headless runs).")
        )

    # 5. Quarantine folder writable
    q_dir = Path(quarantine_dir) if quarantine_dir is not None else get_default_quarantine_dir()
    try:
        q_dir.mkdir(parents=True, exist_ok=True)
        probe = q_dir / f".self_test_probe_{os.getpid()}.tmp"
        probe.write_text("shadowtrace-quarantine-writable-ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        checks.append(SelfTestCheck("quarantine_writable", "pass", f"Quarantine folder is writable: '{q_dir}'."))
    except OSError as exc:
        checks.append(SelfTestCheck("quarantine_writable", "fail", f"Quarantine folder NOT writable ('{q_dir}'): {exc}"))

    # 6. Icons found via resource_path / IconManager
    icons_dir = resource_path("shadowtrace_suite/assets/icons")
    im = IconManager(icons_dir=icons_dir)
    missing_svgs = [
        spec.filename
        for spec in ICON_REGISTRY.values()
        if not (icons_dir / spec.filename).is_file()
    ]
    if missing_svgs:
        checks.append(
            SelfTestCheck(
                "icons",
                "fail",
                f"{len(missing_svgs)} icon(s) missing in '{icons_dir}': {', '.join(missing_svgs[:5])}",
            )
        )
    else:
        # Verify recoloring works on sample icon
        svg_ok = "<svg" in im.get_svg_markup("level_standard", color="#10B981")
        checks.append(
            SelfTestCheck(
                "icons",
                "pass" if svg_ok else "fail",
                f"All {len(ICON_REGISTRY)} registered vector icons verified in '{icons_dir}'.",
            )
        )

    overall_ok = all(c.status != "fail" for c in checks)
    return SelfTestReport(
        ok=overall_ok,
        packaged=is_packaged(),
        checks=tuple(checks),
        inventory=collect_prebuild_inventory(),
    )
