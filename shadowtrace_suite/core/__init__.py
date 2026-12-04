"""Core safety primitives for ShadowTrace Suite."""

from .exceptions import (
    AdapterConnectionError,
    FileLockedError,
    PathValidationError,
    QuarantineConfirmationRequiredError,
    QuarantineError,
    ScanAbortedError,
    ScanTimeoutError,
    ShadowTraceError,
    SystemPathBlockedError,
)
from .path_guard import PathGuard, to_os_readable_path
from .quarantine import QuarantineEntry, QuarantineManager

__all__ = [
    "AdapterConnectionError",
    "FileLockedError",
    "PathGuard",
    "PathValidationError",
    "QuarantineConfirmationRequiredError",
    "QuarantineEntry",
    "QuarantineError",
    "QuarantineManager",
    "ScanAbortedError",
    "ScanTimeoutError",
    "ShadowTraceError",
    "SystemPathBlockedError",
    "to_os_readable_path",
]
