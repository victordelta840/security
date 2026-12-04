"""ShadowTrace Phase 2 — Quick Heal + Jarvis PySide6 GUI package.

Exports `launch_gui` safely so importing `shadowtrace_suite.gui` in headless
environments without PySide6 installed does not crash the application.
"""

from __future__ import annotations

from .app import launch_gui
from .themes_dual import THEME_SPECS, VALID_THEMES, build_dual_theme_qss

__all__ = ["THEME_SPECS", "VALID_THEMES", "build_dual_theme_qss", "launch_gui"]
