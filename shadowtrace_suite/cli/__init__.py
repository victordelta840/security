"""ShadowTrace Phase 3 — Headless CLI package.

Exit code contract (Rule F):
- 0 (EXIT_OK): Command completed cleanly with no threats found.
- 1 (EXIT_ERROR): Invalid arguments, safety guard refusal, or runtime error.
- 2 (EXIT_THREATS_FOUND): One or more threats (BLOCK / WARN) or audit tamper detected.
"""

from __future__ import annotations

from .main import EXIT_ERROR, EXIT_OK, EXIT_THREATS_FOUND, main, run_cli

__all__ = [
    "EXIT_ERROR",
    "EXIT_OK",
    "EXIT_THREATS_FOUND",
    "main",
    "run_cli",
]
