"""Strict input validation and sanitization for all CLI arguments (Rule E).

Rejects null bytes, unsafe control characters, path-traversal IDs, and
out-of-range numeric arguments before they reach adapters or filesystem I/O.
"""

from __future__ import annotations

import re

VALID_SHIELD_KEYS = (
    "lockfileIntegrity",
    "installHookGuard",
    "typosquatShield",
    "workflowFirewall",
)

_QUARANTINE_ID_RE = re.compile(r"^q-[a-f0-9]{12}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_text_arg(value: str, *, field_name: str, max_length: int = 2000) -> str:
    """Reject empty or control-character-polluted text arguments."""
    if not isinstance(value, str):
        raise ValueError(f"'{field_name}' must be a string.")
    if "\x00" in value or _CONTROL_CHARS_RE.search(value):
        raise ValueError(f"'{field_name}' contains illegal control characters.")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"'{field_name}' cannot be empty.")
    if len(cleaned) > max_length:
        raise ValueError(f"'{field_name}' exceeds maximum length of {max_length} characters.")
    return cleaned


def sanitize_path_arg(value: str, *, field_name: str = "target") -> str:
    """Basic CLI-level path sanitization (paired with PathGuard for OS/traversal checks)."""
    cleaned = sanitize_text_arg(value, field_name=field_name, max_length=4096)
    return cleaned


def validate_quarantine_id(value: str) -> str:
    """Ensure quarantine IDs strictly match the generated `q-<12 hex>` pattern."""
    cleaned = sanitize_text_arg(value, field_name="quarantine_id", max_length=32)
    if not _QUARANTINE_ID_RE.match(cleaned):
        raise ValueError(
            f"Invalid quarantine ID '{cleaned}'. Expected format like 'q-a1b2c3d4e5f6'."
        )
    return cleaned


def validate_shield_key(value: str) -> str:
    """Validate real-time shield toggle key against known ShadowTrace shield names."""
    cleaned = sanitize_text_arg(value, field_name="shield", max_length=40)
    if cleaned not in VALID_SHIELD_KEYS:
        allowed = ", ".join(VALID_SHIELD_KEYS)
        raise ValueError(f"Unknown shield '{cleaned}'. Choose one of: {allowed}.")
    return cleaned


def validate_confidence(value: float) -> float:
    """Ensure confidence values stay strictly within [0.0, 1.0]."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("Confidence must be a number between 0.0 and 1.0.")
    fval = float(value)
    if fval < 0.0 or fval > 1.0:
        raise ValueError(f"Confidence {fval} out of range [0.0, 1.0].")
    return round(fval, 4)
