"""ShadowTrace Companion Suite — Phase 1 Foundation Package.

Zero-regression Python architecture wrapping the untouched ShadowTrace engine
through thin adapter classes, validated configuration, rotating logging,
path safety guards, and reversible quarantine storage.
"""

__version__ = "1.0.0-phase1"

from .bootstrap import ShadowTraceRuntime, create_runtime

__all__ = ["ShadowTraceRuntime", "__version__", "create_runtime"]
