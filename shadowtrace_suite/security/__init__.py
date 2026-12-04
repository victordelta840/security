"""ShadowTrace Phase 5 — Security Levels & Risk Scoring Engine."""

from __future__ import annotations

from .advanced_levels import (
    ADVANCED_LEVEL_PRESETS,
    ENGINE_CAPABILITIES,
    AdvancedSecurityLevel,
    AdvancedSecurityLevelManager,
    DoubleConfirmationRequiredError,
    LevelChangeAudit,
    LevelPresetSpec,
    LevelRuntimeSnapshot,
    LevelSettings,
    LoweringConfirmationRequiredError,
    PinRequiredError,
    SecurityLevelError,
    diff_level_settings,
    hash_pin,
    verify_pin,
)
from .manager import LevelSwitchResult, SecurityLevelManager
from .policy_engine import (
    POLICY_SCHEMA_VERSION,
    AutoEscalationState,
    PolicyChangeRecord,
    PolicyEngine,
    PolicySignatureError,
    SecurityPolicy,
)
from .profiles import SECURITY_PROFILES, SecurityProfile, get_profile
from .risk_scoring import RiskAssessment, RiskBand, compute_composite_risk_score
from .score_advisor import (
    PROTECTION_MATRIX_ROWS,
    AdvisorItem,
    SecurityScoreReport,
    compute_security_score,
)

__all__ = [
    "ADVANCED_LEVEL_PRESETS",
    "AdvisorItem",
    "AutoEscalationState",
    "ENGINE_CAPABILITIES",
    "AdvancedSecurityLevel",
    "AdvancedSecurityLevelManager",
    "DoubleConfirmationRequiredError",
    "LevelChangeAudit",
    "LevelPresetSpec",
    "LevelRuntimeSnapshot",
    "LevelSettings",
    "LevelSwitchResult",
    "LoweringConfirmationRequiredError",
    "POLICY_SCHEMA_VERSION",
    "PROTECTION_MATRIX_ROWS",
    "PinRequiredError",
    "PolicyChangeRecord",
    "PolicyEngine",
    "PolicySignatureError",
    "RiskAssessment",
    "RiskBand",
    "SECURITY_PROFILES",
    "SecurityLevelError",
    "SecurityLevelManager",
    "SecurityPolicy",
    "SecurityProfile",
    "SecurityScoreReport",
    "compute_composite_risk_score",
    "compute_security_score",
    "diff_level_settings",
    "get_profile",
    "hash_pin",
    "verify_pin",
]
