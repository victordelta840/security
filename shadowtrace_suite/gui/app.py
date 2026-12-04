"""GUI launcher with Safe-Mode fallback and global crash-hook wiring (PySide6==6.7.2)."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Optional

from ..bootstrap import create_runtime
from ..logging_setup import install_global_exception_handlers

logger = logging.getLogger("shadowtrace.gui.app")


def launch_gui(
    config_path: Optional[Path | str] = None,
    *,
    safe_mode: bool = False,
    disable_animations: bool = False,
) -> int:
    """Launch the ShadowTrace Quick Heal + Jarvis PySide6 desktop GUI.

    Falls back gracefully with an actionable message if PySide6 is missing or if
    a display server is unavailable (Rule C Safe Mode fallback).
    """
    runtime = create_runtime(config_path=config_path, console_logging=False)
    if safe_mode:
        runtime.config.safe_mode = True

    try:
        from PySide6.QtWidgets import QApplication
        from .main_window import ShadowTraceMainWindow
        from .theme import JARVIS_QSS
        from .workers import ErrorBridge
    except ImportError as exc:
        runtime.logger.error("PySide6 unavailable (%s); cannot launch desktop GUI.", exc)
        print(
            "ShadowTrace GUI requires PySide6==6.7.2.\n"
            "Install dependencies with: pip install -r shadowtrace_suite/requirements.txt\n"
            "You can still run ShadowTrace in headless CLI mode (Phase 3).",
            file=sys.stderr,
        )
        runtime.shutdown()
        return 1

    try:
        app = QApplication.instance()
        if app is None:
            app = QApplication(sys.argv)
        app.setApplicationName("ShadowTrace")
        app.setStyleSheet(JARVIS_QSS)

        window = ShadowTraceMainWindow(
            runtime,
            animations_enabled=not (disable_animations or safe_mode),
        )
        bridge = ErrorBridge(window)
        bridge.friendly_error.connect(window.show_friendly_error)
        install_global_exception_handlers(on_friendly_error=bridge.emit_error)

        window.show()
        return int(app.exec())
    except RuntimeError as exc:
        runtime.logger.critical("Fatal GUI initialization error: %s", exc)
        print(
            f"ShadowTrace GUI could not initialize safely ({exc}). "
            "Check logs/shadowtrace.log for technical details.",
            file=sys.stderr,
        )
        runtime.shutdown()
        return 1
