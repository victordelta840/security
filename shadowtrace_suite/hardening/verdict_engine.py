"""Task 9.1: Multi-Layer Weighted Verdict Engine with 'Why?' layer attribution.

Combines independent scores from 5 layers:
- signature (known threats / IOCs)
- heuristic (static rules / structural anomalies)
- deep_learning (neural classifier)
- behavior (anti-ransomware / LOLBin / process anomalies)
- reputation (blocklist / opt-in hash intelligence)

Defense-in-depth rules:
- Any SINGLE high-confidence layer (>= 0.85) triggers BLOCK so one weak layer never suppresses a real threat.
- Multiple medium-confidence layers (>= 2 layers at >= 0.45) ALSO escalate to BLOCK.
- Every verdict carries a transparent layer-by-layer breakdown for the UI/CLI/AI "Why?" explanation.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Optional

from ..security.advanced_levels import AdvancedSecurityLevel


DEFAULT_LAYER_WEIGHTS: dict[str, float] = {
    "signature": 0.30,
    "heuristic": 0.20,
    "deep_learning": 0.20,
    "behavior": 0.20,
    "reputation": 0.10,
}

_LEVEL_THRESHOLDS: dict[AdvancedSecurityLevel, tuple[float, float]] = {
    # (warn_threshold, block_threshold) on 0.0..1.0 scale
    AdvancedSecurityLevel.BASIC: (0.60, 0.85),
    AdvancedSecurityLevel.STANDARD: (0.50, 0.78),
    AdvancedSecurityLevel.ADVANCED: (0.45, 0.72),
    AdvancedSecurityLevel.MAXIMUM: (0.40, 0.65),
    AdvancedSecurityLevel.LOCKDOWN: (0.35, 0.58),
    AdvancedSecurityLevel.CUSTOM: (0.45, 0.72),
}


@dataclass(frozen=True, slots=True)
class LayerSignal:
    """Single detection layer's score (0..1) and human-readable reasons."""

    layer: str  # signature | heuristic | deep_learning | behavior | reputation
    score: float
    enabled: bool = True
    indicators: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class MultiLayerVerdict:
    """Fused multi-layer verdict with transparent 'Why?' attribution."""

    decision: str  # ALLOW | WARN | BLOCK
    composite_score: float  # 0.0 .. 1.0
    risk_score_0_100: float
    trigger_rule: str
    contributing_layers: tuple[dict[str, object], ...] = field(default_factory=tuple)
    explanation_lines: tuple[str, ...] = field(default_factory=tuple)


def _safe_score(val: float) -> float:
    if not isinstance(val, (int, float)) or math.isnan(val) or math.isinf(val):
        raise ValueError(f"Layer score must be a finite float, got {val!r}")
    return max(0.0, min(1.0, float(val)))


class MultiLayerVerdictEngine:
    """Fuses independent security layers so no single weak layer controls the outcome."""

    SINGLE_HIGH_CONFIDENCE_BLOCK = 0.85
    MEDIUM_CORROBORATION_THRESHOLD = 0.45
    MEDIUM_CORROBORATION_COUNT = 2

    def __init__(
        self,
        *,
        enabled: bool = True,
        weights: Optional[dict[str, float]] = None,
    ) -> None:
        self.enabled = enabled
        self._weights = dict(weights or DEFAULT_LAYER_WEIGHTS)

    def evaluate(
        self,
        signals: list[LayerSignal],
        *,
        level: AdvancedSecurityLevel = AdvancedSecurityLevel.STANDARD,
        whitelisted: bool = False,
    ) -> MultiLayerVerdict:
        if whitelisted:
            return MultiLayerVerdict(
                decision="ALLOW",
                composite_score=0.0,
                risk_score_0_100=0.0,
                trigger_rule="allow_list_match",
                contributing_layers=(),
                explanation_lines=("File matches verified allow-list entry; bypassed threat scoring.",),
            )

        active = [s for s in signals if s.enabled]
        if not active:
            return MultiLayerVerdict(
                decision="ALLOW",
                composite_score=0.0,
                risk_score_0_100=0.0,
                trigger_rule="no_active_layers",
                contributing_layers=(),
                explanation_lines=("No detection layers were enabled for this evaluation.",),
            )

        weighted_sum = 0.0
        weight_total = 0.0
        high_layers: list[str] = []
        medium_layers: list[str] = []
        contrib: list[dict[str, object]] = []
        why_lines: list[str] = []

        for sig in active:
            sc = _safe_score(sig.score)
            w = max(0.01, float(self._weights.get(sig.layer, 0.15)))
            weighted_sum += sc * w
            weight_total += w
            if sc >= self.SINGLE_HIGH_CONFIDENCE_BLOCK:
                high_layers.append(sig.layer)
            if sc >= self.MEDIUM_CORROBORATION_THRESHOLD:
                medium_layers.append(sig.layer)
            contrib.append(
                {
                    "layer": sig.layer,
                    "score": round(sc, 4),
                    "score_0_100": round(sc * 100.0, 1),
                    "weight": w,
                    "indicators": list(sig.indicators),
                }
            )
            if sc >= 0.25 or sig.indicators:
                reason_txt = "; ".join(sig.indicators[:3]) if sig.indicators else "elevated score"
                why_lines.append(f"{sig.layer.replace('_', ' ').title()} ({int(round(sc * 100))}%): {reason_txt}")

        weighted_avg = weighted_sum / weight_total if weight_total > 0 else 0.0
        max_score = max(_safe_score(s.score) for s in active)
        warn_t, block_t = _LEVEL_THRESHOLDS.get(level, (0.50, 0.78))

        if high_layers:
            decision = "BLOCK"
            composite = max(weighted_avg, max_score)
            trigger = f"single_high_confidence_layer ({', '.join(high_layers)})"
        elif len(medium_layers) >= self.MEDIUM_CORROBORATION_COUNT:
            decision = "BLOCK"
            composite = max(weighted_avg, min(0.95, max_score + 0.15))
            trigger = f"multi_layer_corroboration ({', '.join(medium_layers)})"
        elif weighted_avg >= block_t:
            decision = "BLOCK"
            composite = weighted_avg
            trigger = f"weighted_block_threshold ({level.value})"
        elif weighted_avg >= warn_t or max_score >= warn_t:
            decision = "WARN"
            composite = max(weighted_avg, max_score * 0.85)
            trigger = f"weighted_warn_threshold ({level.value})"
        else:
            decision = "ALLOW"
            composite = weighted_avg
            trigger = "below_thresholds"

        composite = round(max(0.0, min(1.0, composite)), 4)
        if not why_lines:
            why_lines.append("All active layers reported low risk scores.")

        return MultiLayerVerdict(
            decision=decision,
            composite_score=composite,
            risk_score_0_100=round(composite * 100.0, 1),
            trigger_rule=trigger,
            contributing_layers=tuple(contrib),
            explanation_lines=tuple(why_lines),
        )
