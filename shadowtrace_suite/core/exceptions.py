"""Specific, typed exception hierarchy for ShadowTrace Suite.

Every module catches and raises explicit exceptions from this hierarchy or
standard Python OS/network exceptions — never bare `except:`.
"""

from __future__ import annotations


class ShadowTraceError(Exception):
    """Base exception carrying both a user-friendly summary and technical detail."""

    def __init__(self, user_message: str, technical_detail: str = "") -> None:
        super().__init__(user_message if not technical_detail else f"{user_message} ({technical_detail})")
        self.user_message = user_message
        self.technical_detail = technical_detail or user_message


class PathValidationError(ShadowTraceError):
    """Raised when a user-supplied path fails sanitization or traversal checks."""


class SystemPathBlockedError(PathValidationError):
    """Raised when attempting to scan or quarantine a protected OS or app path."""


class ScanAbortedError(ShadowTraceError):
    """Raised when a scan is canceled cleanly via its cancellation event."""


class ScanTimeoutError(ShadowTraceError):
    """Raised when a single file exceeds the configured per-file scan timeout."""


class FileLockedError(ShadowTraceError):
    """Raised when a target file is locked or in use by another process."""


class AdapterConnectionError(ShadowTraceError):
    """Raised when the ShadowTrace HTTP backend cannot be reached or returns an error."""


class QuarantineError(ShadowTraceError):
    """Raised when quarantine or restore fails safely without modifying the original."""


class QuarantineConfirmationRequiredError(QuarantineError):
    """Raised when quarantine is attempted without explicit user confirmation or high confidence."""
