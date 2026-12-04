"""Immutable security-level profiles for ShadowTrace (Basic, Balanced, Advanced).

Enforces Rule D false-positive protection:
- Basic & Balanced ALWAYS require explicit user confirmation before quarantine.
- Advanced enables auto-quarantine ONLY above a strict high-confidence threshold
  (>= 0.95) and never on whitelisted or protected system paths.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..config.schema import SecurityLevel


@dataclass(frozen=True, slots=True)
class SecurityProfile:
    """Policy thresholds, shield defaults, and quarantine safety bounds per level."""

    level: SecurityLevel
    display_name: str
    description: str
    tau_warn: float
    tau_block: float
    composite_warn: float
    composite_block: float
    lockfile_integrity_shield: bool
    install_hook_guard: bool
    typosquat_shield: bool
    workflow_firewall: bool
    deep_learning_enabled: bool
    auto_quarantine_enabled: bool
    auto_quarantine_min_confidence: float
    require_quarantine_confirmation: bool
    max_file_size_mb: int

    def to_backend_thresholds(self) -> dict[str, float]:
        """Return threshold payload matching `PUT /v1/policy` in untouched `server.ts`."""
        return {
            "tauWarn": self.tau_warn,
            "tauBlock": self.tau_block,
            "compositeWarn": self.composite_warn,
            "compositeBlock": self.composite_block,
        }


SECURITY_PROFILES: dict[SecurityLevel, SecurityProfile] = {
    SecurityLevel.BASIC: SecurityProfile(
        level=SecurityLevel.BASIC,
        display_name="Basic Protection",
        description="Lightweight heuristic scanning with minimal alerts and manual-only quarantine.",
        tau_warn=0.60,
        tau_block=0.88,
        composite_warn=0.50,
        composite_block=0.82,
        lockfile_integrity_shield=True,
        install_hook_guard=True,
        typosquat_shield=False,
        workflow_firewall=False,
        deep_learning_enabled=False,
        auto_quarantine_enabled=False,
        auto_quarantine_min_confidence=0.98,
        require_quarantine_confirmation=True,
        max_file_size_mb=25,
    ),
    SecurityLevel.BALANCED: SecurityProfile(
        level=SecurityLevel.BALANCED,
        display_name="Balanced Protection",
        description="Recommended Quick Heal posture: all 4 shields active, DL + heuristic scoring, confirmation required.",
        tau_warn=0.45,
        tau_block=0.75,
        composite_warn=0.35,
        composite_block=0.65,
        lockfile_integrity_shield=True,
        install_hook_guard=True,
        typosquat_shield=True,
        workflow_firewall=True,
        deep_learning_enabled=True,
        auto_quarantine_enabled=False,
        auto_quarantine_min_confidence=0.95,
        require_quarantine_confirmation=True,
        max_file_size_mb=50,
    ),
    SecurityLevel.ADVANCED: SecurityProfile(
        level=SecurityLevel.ADVANCED,
        display_name="Advanced Hardened",
        description=(
            "Maximum sensitivity across all 4 shields + DL scoring. Auto-quarantine triggers "
            "ONLY above 95% confidence with whitelist and system-path protection."
        ),
        tau_warn=0.30,
        tau_block=0.62,
        composite_warn=0.25,
        composite_block=0.52,
        lockfile_integrity_shield=True,
        install_hook_guard=True,
        typosquat_shield=True,
        workflow_firewall=True,
        deep_learning_enabled=True,
        auto_quarantine_enabled=True,
        auto_quarantine_min_confidence=0.95,
        require_quarantine_confirmation=False,
        max_file_size_mb=100,
    ),
}


def get_profile(level: SecurityLevel | str) -> SecurityProfile:
    """Resolve a SecurityLevel enum or string name into its immutable SecurityProfile."""
    if isinstance(level, SecurityLevel):
        return SECURITY_PROFILES[level]
    cleaned = str(level).strip().lower()
    try:
        resolved = SecurityLevel(cleaned)
    except ValueError as exc:
        valid = ", ".join(item.value for item in SecurityLevel)
        raise ValueError(f"Unsupported security level {level!r}. Expected one of: {valid}.") from exc
    return SECURITY_PROFILES[resolved]
