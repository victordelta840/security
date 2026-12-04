"""Deterministic, bounded risk-score engine with false-positive protection (Rules D, G, H).

Combines heuristic scores, optional deep-learning inference scores (falling back
cleanly to heuristic-only when DL is disabled or unavailable), blast-radius impact,
and corrupted-file signals under the active SecurityProfile.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from ..config.schema import SecurityLevel
from .profiles import SecurityProfile, get_profile


class RiskBand(str, Enum):
    """Normalized severity band for UI, CLI, and policy actions."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    """Structured output of `compute_composite_risk_score`."""

    final_score: float
    composite_score: float
    band: RiskBand
    action: str  # ALLOW | WARN | BLOCK
    eligible_for_auto_quarantine: bool
    used_deep_learning: bool
    security_level: SecurityLevel
    reasons: list[str] = field(default_factory=list)


def _clamp_unit(value: float, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"'{field_name}' must be a finite float in [0.0, 1.0].")
    fval = float(value)
    if math.isnan(fval) or math.isinf(fval):
        raise ValueError(f"'{field_name}' must not be NaN or infinity.")
    return max(0.0, min(1.0, fval))


def compute_composite_risk_score(
    heuristic_score: float,
    *,
    dl_score: Optional[float] = None,
    blast_radius_impact: float = 0.5,
    corrupted_structure: bool = False,
    hard_ioc_detected: bool = False,
    whitelisted: bool = False,
    is_protected_system_path: bool = False,
    profile: Optional[SecurityProfile | SecurityLevel | str] = None,
) -> RiskAssessment:
    """Compute bounded risk score, band, policy decision, and auto-quarantine eligibility.

    False-positive protection rules:
    1. Whitelisted files ALWAYS return `ALLOW`, score `0.0`, and `eligible_for_auto_quarantine=False`.
    2. Protected OS/application paths are NEVER eligible for auto-quarantine.
    3. Corrupted/truncated files raise at least a `WARN` without auto-quarantining.
    4. `eligible_for_auto_quarantine` is True ONLY in profiles with `auto_quarantine_enabled=True`
       (Advanced) AND when `final_score >= profile.auto_quarantine_min_confidence` (>= 0.95).
    """
    active_profile = (
        profile if isinstance(profile, SecurityProfile) else get_profile(profile or SecurityLevel.BALANCED)
    )

    h_score = _clamp_unit(heuristic_score, "heuristic_score")
    impact = _clamp_unit(blast_radius_impact, "blast_radius_impact")

    if whitelisted:
        return RiskAssessment(
            final_score=0.0,
            composite_score=0.0,
            band=RiskBand.LOW,
            action="ALLOW",
            eligible_for_auto_quarantine=False,
            used_deep_learning=False,
            security_level=active_profile.level,
            reasons=["File matched user whitelist/exclusion policy; allowed safely."],
        )

    reasons: list[str] = []
    used_dl = False

    if dl_score is not None and active_profile.deep_learning_enabled:
        d_score = _clamp_unit(dl_score, "dl_score")
        # Weighted ensemble: 55% heuristic rules + 45% calibrated DL probability
        blended = 0.55 * h_score + 0.45 * d_score
        used_dl = True
        reasons.append(f"Fused heuristic ({h_score:.2f}) and deep-learning ({d_score:.2f}) scores.")
    else:
        blended = h_score
        if dl_score is not None and not active_profile.deep_learning_enabled:
            reasons.append("Deep-learning score ignored under Basic profile; using heuristics only.")
        else:
            reasons.append("Heuristic-only scoring active (DL unavailable or not invoked).")

    if corrupted_structure:
        blended = max(blended, max(active_profile.tau_warn, 0.52))
        reasons.append("Corrupted or truncated file structure detected.")

    if hard_ioc_detected:
        blended = max(blended, 0.98)
        reasons.append("Hard indicator of compromise (e.g., EICAR or critical install-hook shell) detected.")

    final_score = round(max(0.0, min(1.0, blended)), 4)
    composite_score = round(max(0.0, min(1.0, final_score * (0.4 + 0.6 * impact))), 4)

    if final_score >= active_profile.tau_block or composite_score >= active_profile.composite_block:
        action = "BLOCK"
    elif final_score >= active_profile.tau_warn or composite_score >= active_profile.composite_warn:
        action = "WARN"
    else:
        action = "ALLOW"

    if final_score >= 0.85:
        band = RiskBand.CRITICAL
    elif final_score >= 0.60:
        band = RiskBand.HIGH
    elif final_score >= 0.35:
        band = RiskBand.MEDIUM
    else:
        band = RiskBand.LOW

    # Strict Rule D false-positive guard for automatic quarantine
    auto_quarantine_ok = (
        active_profile.auto_quarantine_enabled
        and action == "BLOCK"
        and not corrupted_structure
        and not is_protected_system_path
        and final_score >= active_profile.auto_quarantine_min_confidence
    )

    return RiskAssessment(
        final_score=final_score,
        composite_score=composite_score,
        band=band,
        action=action,
        eligible_for_auto_quarantine=auto_quarantine_ok,
        used_deep_learning=used_dl,
        security_level=active_profile.level,
        reasons=reasons,
    )
