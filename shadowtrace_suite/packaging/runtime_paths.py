"""Step 10A: Packaging Path Resolver (`resource_path` + %APPDATA% / %PROGRAMDATA% routing).

Works identically in:
- Normal Python development runs (`python -m shadowtrace_suite ...`)
- PyInstaller 6.10.0 packaged builds (`sys.frozen` + `sys._MEIPASS`, one-folder or one-file)
- Nuitka standalone builds

Read-only bundled assets (SVG icons, ONNX model files, manifests) are loaded via
`resource_path(...)`. All writable runtime data (config, rotating logs, quarantine
vault, caches) are placed in OS user/program data directories so ShadowTrace never
needs write permission inside `C:\\Program Files\\ShadowTrace`.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path
from typing import Any

APP_VENDOR_DIR_NAME = "ShadowTrace"


def is_packaged() -> bool:
    """Return True when running inside a PyInstaller or Nuitka packaged executable."""
    return bool(getattr(sys, "frozen", False)) or ("__compiled__" in globals())


def get_bundle_root() -> Path:
    """Return the root directory containing read-only bundled application files."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass).resolve()
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    # Repo root is two levels up from shadowtrace_suite/packaging/runtime_paths.py
    return Path(__file__).resolve().parents[2]


def resource_path(relative_path: str | Path) -> Path:
    """Resolve a bundled read-only resource path for both dev and PyInstaller (`_MEIPASS`) runs."""
    rel = Path(relative_path)
    if rel.is_absolute():
        return rel
    candidate = get_bundle_root() / rel
    if candidate.exists():
        return candidate
    # Fallback relative to shadowtrace_suite package directory
    pkg_candidate = Path(__file__).resolve().parents[1] / rel
    if pkg_candidate.exists():
        return pkg_candidate
    return candidate


def _is_dir_writable(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / f".st_write_probe_{os.getpid()}.tmp"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def get_user_data_dir() -> Path:
    """Return per-user writable data dir (`%APPDATA%\\ShadowTrace` on Windows)."""
    override = os.environ.get("SHADOWTRACE_DATA_DIR", "").strip()
    if override:
        p = Path(override).expanduser().resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p

    if sys.platform.startswith("win"):
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        target = Path(base) / APP_VENDOR_DIR_NAME
    elif sys.platform == "darwin":
        target = Path.home() / "Library" / "Application Support" / APP_VENDOR_DIR_NAME
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
        target = Path(xdg) / "shadowtrace"

    try:
        target.mkdir(parents=True, exist_ok=True)
        return target
    except OSError:
        fallback = Path(tempfile.gettempdir()) / "shadowtrace-user"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def get_program_data_dir() -> Path:
    """Return machine-wide writable data dir (`%PROGRAMDATA%\\ShadowTrace` on Windows),
    falling back safely to per-user `%APPDATA%\\ShadowTrace` if ProgramData is read-only.
    """
    override = os.environ.get("SHADOWTRACE_PROGRAM_DATA_DIR", "").strip()
    if override:
        p = Path(override).expanduser().resolve()
        if _is_dir_writable(p):
            return p

    if sys.platform.startswith("win"):
        prog_data = os.environ.get("PROGRAMDATA")
        if prog_data:
            candidate = Path(prog_data) / APP_VENDOR_DIR_NAME
            if _is_dir_writable(candidate):
                return candidate
    return get_user_data_dir()


def get_cache_dir() -> Path:
    """Return writable cache directory (`%LOCALAPPDATA%\\ShadowTrace\\cache` on Windows)."""
    override = os.environ.get("SHADOWTRACE_CACHE_DIR", "").strip()
    if override:
        p = Path(override).expanduser().resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p

    if sys.platform.startswith("win"):
        base = os.environ.get("LOCALAPPDATA") or str(get_user_data_dir())
        target = Path(base) / APP_VENDOR_DIR_NAME / "cache"
    elif sys.platform == "darwin":
        target = Path.home() / "Library" / "Caches" / APP_VENDOR_DIR_NAME
    else:
        xdg = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
        target = Path(xdg) / "shadowtrace"

    try:
        target.mkdir(parents=True, exist_ok=True)
        return target
    except OSError:
        return get_user_data_dir() / "cache"


def get_default_config_path() -> Path:
    """Default config file stored outside Program Files (`%APPDATA%\\ShadowTrace\\config\\...`)."""
    return get_user_data_dir() / "config" / "shadowtrace_config.json"


def get_default_log_file() -> Path:
    """Default rotating log file outside Program Files (`%APPDATA%\\ShadowTrace\\logs\\shadowtrace.log`)."""
    return get_user_data_dir() / "logs" / "shadowtrace.log"


def get_default_quarantine_dir() -> Path:
    """Default quarantine vault (`%PROGRAMDATA%\\ShadowTrace\\quarantine` or user fallback)."""
    return get_program_data_dir() / "quarantine"


def get_default_llm_config_path() -> Path:
    return get_user_data_dir() / "config" / "shadowtrace_llm_config.json"


def get_default_llm_usage_path() -> Path:
    return get_cache_dir() / "llm_usage.json"


def collect_prebuild_inventory() -> dict[str, Any]:
    """Enumerate imports, bundled assets, models, configs, and native DLLs for PyInstaller."""
    icons_dir = resource_path("shadowtrace_suite/assets/icons")
    svg_files = sorted(p.name for p in icons_dir.glob("*.svg")) if icons_dir.is_dir() else []
    models_dir = resource_path("shadowtrace_suite/dl/models")
    model_files = sorted(p.name for p in models_dir.glob("*")) if models_dir.is_dir() else []

    return {
        "python_target": "3.11 (64-bit)",
        "packaged_mode": is_packaged(),
        "bundle_root": str(get_bundle_root()),
        "writable_paths": {
            "config_file": str(get_default_config_path()),
            "log_file": str(get_default_log_file()),
            "quarantine_dir": str(get_default_quarantine_dir()),
            "cache_dir": str(get_cache_dir()),
        },
        "bundled_data_files": {
            "svg_icons_dir": str(icons_dir),
            "svg_icon_count": len(svg_files),
            "model_files": model_files,
        },
        "hidden_imports": [
            "PySide6.QtSvg",
            "PySide6.QtNetwork",
            "onnxruntime",
            "onnxruntime.capi._pybind_state",
            "anthropic",
            "httpx",
            "keyring.backends.Windows",
            "pyttsx3.drivers",
            "pyttsx3.drivers.sapi5",
            "speech_recognition",
            "rapidfuzz",
        ],
        "expected_windows_dlls": [
            "Qt6Core.dll",
            "Qt6Gui.dll",
            "Qt6Widgets.dll",
            "Qt6Svg.dll",
            "onnxruntime.dll",
            "onnxruntime_providers_shared.dll",
            "vcruntime140.dll",
            "vcruntime140_1.dll",
            "msvcp140.dll",
        ],
    }
