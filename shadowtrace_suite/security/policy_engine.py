"""Task 5 (V3): Unified Policy Engine, Signed Export/Import, Change History,
Per-Folder Maximum Protection, Auto-Escalation, and Tray Quick-Pause.

All UI, CLI, voice, and real-time scanner components read from this single
validated `SecurityPolicy` object so there is never drift between surfaces.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from ..core.exceptions import ShadowTraceError
from .advanced_levels import (
    ADVANCED_LEVEL_PRESETS,
    AdvancedSecurityLevel,
    AdvancedSecurityLevelManager,
    LevelChangeAudit,
    LevelSettings,
    PinRequiredError,
    SecurityLevelError,
)

logger = logging.getLogger("shadowtrace.security.policy_engine")

POLICY_SCHEMA_VERSION = 3

_ESCALATION_STEP: dict[AdvancedSecurityLevel, AdvancedSecurityLevel] = {
    AdvancedSecurityLevel.BASIC: AdvancedSecurityLevel.STANDARD,
    AdvancedSecurityLevel.STANDARD: AdvancedSecurityLevel.ADVANCED,
    AdvancedSecurityLevel.ADVANCED: AdvancedSecurityLevel.MAXIMUM,
    AdvancedSecurityLevel.MAXIMUM: AdvancedSecurityLevel.MAXIMUM,
    AdvancedSecurityLevel.LOCKDOWN: AdvancedSecurityLevel.LOCKDOWN,
    AdvancedSecurityLevel.CUSTOM: AdvancedSecurityLevel.ADVANCED,
}

_PAUSE_DURATIONS_SEC: dict[str, Optional[float]] = {
    "15m": 15 * 60.0,
    "1h": 60 * 60.0,
    "until_restart": None,
}


class PolicySignatureError(ShadowTraceError):
    """Raised when an imported policy bundle fails HMAC-SHA256 verification."""


@dataclass(frozen=True, slots=True)
class PolicyChangeRecord:
    """Audit log entry tracking who changed what and when."""

    timestamp: str
    actor: str  # gui | cli | voice | auto_escalation | policy_import | revert
    previous_level: str
    new_level: str
    reason: str
    changed_keys: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "actor": self.actor,
            "previous_level": self.previous_level,
            "new_level": self.new_level,
            "reason": self.reason,
            "changed_keys": list(self.changed_keys),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PolicyChangeRecord:
        return cls(
            timestamp=str(raw.get("timestamp", "")),
            actor=str(raw.get("actor", "system")),
            previous_level=str(raw.get("previous_level", "standard")),
            new_level=str(raw.get("new_level", "standard")),
            reason=str(raw.get("reason", "")),
            changed_keys=tuple(str(k) for k in raw.get("changed_keys", [])),
        )


@dataclass(frozen=True, slots=True)
class AutoEscalationState:
    """Tracks temporary threat-triggered level elevation (OFF by default)."""

    enabled: bool = False
    duration_minutes: int = 30
    active: bool = False
    original_level: Optional[str] = None
    escalated_level: Optional[str] = None
    expires_at_epoch: Optional[float] = None
    trigger_reason: Optional[str] = None


@dataclass(frozen=True, slots=True)
class SecurityPolicy:
    """Single validated policy object consumed by GUI, CLI, Voice, and real-time engines."""

    schema_version: int = POLICY_SCHEMA_VERSION
    policy_version: int = 1
    active_level: AdvancedSecurityLevel = AdvancedSecurityLevel.STANDARD
    settings: LevelSettings = field(
        default_factory=lambda: ADVANCED_LEVEL_PRESETS[AdvancedSecurityLevel.STANDARD].settings
    )
    gaming_silent_mode: bool = False
    prompt_behavior: str = "ask_suspicious"  # silent | ask_suspicious | prompt_all
    exclusions: tuple[str, ...] = ()
    protected_folders: tuple[str, ...] = ()
    auto_escalation: AutoEscalationState = field(default_factory=AutoEscalationState)
    protection_paused: bool = False
    pause_mode: Optional[str] = None
    pause_until_epoch: Optional[float] = None
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "policy_version": self.policy_version,
            "active_level": self.active_level.value,
            "settings": self.settings.to_dict(),
            "gaming_silent_mode": self.gaming_silent_mode,
            "prompt_behavior": self.prompt_behavior,
            "exclusions": list(self.exclusions),
            "protected_folders": list(self.protected_folders),
            "auto_escalation": asdict(self.auto_escalation),
            "protection_paused": self.protection_paused,
            "pause_mode": self.pause_mode,
            "pause_until_epoch": self.pause_until_epoch,
            "updated_at": self.updated_at,
        }


class PolicyEngine:
    """Unified Policy Engine wrapping AdvancedSecurityLevelManager with V3 capabilities."""

    def __init__(
        self,
        state_dir: str | Path,
        *,
        level_manager: Optional[AdvancedSecurityLevelManager] = None,
        clock: Optional[Any] = None,
    ) -> None:
        self._dir = Path(state_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._meta_path = self._dir / "policy_engine_v3.json"
        self._level_mgr = level_manager or AdvancedSecurityLevelManager(
            self._dir / "security_levels.json"
        )
        self._clock = clock or time.time
        self._lock = threading.RLock()

        self._policy_version: int = 1
        self._prompt_behavior: str = "ask_suspicious"
        self._exclusions: list[str] = []
        self._protected_folders: list[str] = []
        self._history: list[PolicyChangeRecord] = []
        self._auto_esc_enabled: bool = False
        self._auto_esc_duration_min: int = 30
        self._auto_esc_active: bool = False
        self._auto_esc_original: Optional[str] = None
        self._auto_esc_target: Optional[str] = None
        self._auto_esc_expires: Optional[float] = None
        self._auto_esc_reason: Optional[str] = None
        self._pause_mode: Optional[str] = None
        self._pause_until: Optional[float] = None

        self._load_meta()

    @property
    def level_manager(self) -> AdvancedSecurityLevelManager:
        return self._level_mgr

    # ------------------------------------------------------------------
    # Single Unified Policy Snapshot
    # ------------------------------------------------------------------
    def get_policy(self) -> SecurityPolicy:
        """Return an immutable validated SecurityPolicy snapshot for all subsystems."""
        with self._lock:
            self._expire_timers_locked()
            snap = self._level_mgr.get_active_settings()
            return SecurityPolicy(
                schema_version=POLICY_SCHEMA_VERSION,
                policy_version=self._policy_version,
                active_level=snap.active_level,
                settings=snap.settings,
                gaming_silent_mode=snap.gaming_silent_mode,
                prompt_behavior=self._prompt_behavior,
                exclusions=tuple(self._exclusions),
                protected_folders=tuple(self._protected_folders),
                auto_escalation=AutoEscalationState(
                    enabled=self._auto_esc_enabled,
                    duration_minutes=self._auto_esc_duration_min,
                    active=self._auto_esc_active,
                    original_level=self._auto_esc_original,
                    escalated_level=self._auto_esc_target,
                    expires_at_epoch=self._auto_esc_expires,
                    trigger_reason=self._auto_esc_reason,
                ),
                protection_paused=self._pause_mode is not None,
                pause_mode=self._pause_mode,
                pause_until_epoch=self._pause_until,
                updated_at=snap.updated_at,
            )

    # ------------------------------------------------------------------
    # Level Switching + History + One-Click Revert
    # ------------------------------------------------------------------
    def switch_level(
        self,
        target_level: AdvancedSecurityLevel | str,
        *,
        actor: str = "gui",
        reason: str = "User selection",
        confirmed_lower: bool = False,
        double_confirmed_lockdown: bool = False,
        pin: Optional[str] = None,
    ) -> LevelChangeAudit:
        with self._lock:
            audit = self._level_mgr.set_level(
                target_level,
                confirmed_lower=confirmed_lower,
                double_confirmed_lockdown=double_confirmed_lockdown,
                pin=pin,
            )
            self._policy_version += 1
            if actor != "auto_escalation":
                self._auto_esc_active = False
                self._auto_esc_original = None
                self._auto_esc_target = None
                self._auto_esc_expires = None
                self._auto_esc_reason = None
            rec = PolicyChangeRecord(
                timestamp=audit.timestamp,
                actor=actor,
                previous_level=audit.previous_level.value,
                new_level=audit.active_level.value,
                reason=reason,
                changed_keys=tuple(c["setting"] for c in audit.changes),
            )
            self._append_history_locked(rec)
            self._persist_meta_locked()
            return audit

    def get_change_history(self, limit: int = 50) -> list[PolicyChangeRecord]:
        with self._lock:
            return list(reversed(self._history[-max(1, limit) :]))

    def revert_to_previous(self, *, pin: Optional[str] = None) -> LevelChangeAudit:
        """One-click 'Revert to previous level' from change history."""
        with self._lock:
            if not self._history:
                raise SecurityLevelError("No previous security level recorded in change history.")
            last = self._history[-1]
            prev = last.previous_level
            if prev == AdvancedSecurityLevel.CUSTOM.value:
                prev = AdvancedSecurityLevel.STANDARD.value
            return self.switch_level(
                prev,
                actor="revert",
                reason=f"Reverted from {last.new_level} back to {prev}",
                confirmed_lower=True,
                double_confirmed_lockdown=(prev == AdvancedSecurityLevel.LOCKDOWN.value),
                pin=pin,
            )

    # ------------------------------------------------------------------
    # Signed Export / Import (HMAC-SHA256)
    # ------------------------------------------------------------------
    def export_signed_policy(self, signing_secret: str) -> str:
        """Serialize the active policy into a tamper-evident HMAC-SHA256 signed JSON bundle."""
        if not signing_secret or len(signing_secret) < 8:
            raise ValueError("Signing secret must be at least 8 characters.")
        policy_dict = self.get_policy().to_dict()
        canonical = json.dumps(policy_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(signing_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        envelope = {
            "format": "shadowtrace_signed_policy_v3",
            "policy": policy_dict,
            "signature_hmac_sha256": sig,
        }
        return json.dumps(envelope, indent=2)

    def import_signed_policy(
        self,
        signed_json: str,
        signing_secret: str,
        *,
        pin: Optional[str] = None,
    ) -> SecurityPolicy:
        """Verify HMAC-SHA256 signature and atomically apply an imported policy bundle."""
        try:
            envelope = json.loads(signed_json)
        except json.JSONDecodeError as exc:
            raise PolicySignatureError(f"Invalid policy JSON: {exc}") from exc

        if not isinstance(envelope, dict) or envelope.get("format") != "shadowtrace_signed_policy_v3":
            raise PolicySignatureError("Unrecognized signed policy bundle format.")

        policy_dict = envelope.get("policy")
        provided_sig = str(envelope.get("signature_hmac_sha256", ""))
        if not isinstance(policy_dict, dict) or not provided_sig:
            raise PolicySignatureError("Missing policy payload or HMAC signature.")

        canonical = json.dumps(policy_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected_sig = hmac.new(signing_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(provided_sig, expected_sig):
            raise PolicySignatureError("Policy signature verification failed: bundle was tampered with or secret mismatch.")

        target_level_str = str(policy_dict.get("active_level", "standard")).lower()
        if target_level_str == AdvancedSecurityLevel.CUSTOM.value:
            target_level_str = AdvancedSecurityLevel.STANDARD.value

        with self._lock:
            self.switch_level(
                target_level_str,
                actor="policy_import",
                reason="Imported verified signed policy bundle",
                confirmed_lower=True,
                double_confirmed_lockdown=(target_level_str == AdvancedSecurityLevel.LOCKDOWN.value),
                pin=pin,
            )
            self._level_mgr.set_gaming_silent_mode(bool(policy_dict.get("gaming_silent_mode", False)))
            pb = str(policy_dict.get("prompt_behavior", "ask_suspicious"))
            if pb in ("silent", "ask_suspicious", "prompt_all"):
                self._prompt_behavior = pb
            self._exclusions = [str(p) for p in policy_dict.get("exclusions", []) if isinstance(p, str)]
            self._protected_folders = [
                str(Path(p).resolve())
                for p in policy_dict.get("protected_folders", [])
                if isinstance(p, str) and p.strip()
            ]
            self._persist_meta_locked()
            return self.get_policy()

    # ------------------------------------------------------------------
    # Per-Folder Protection (Always Maximum Policy)
    # ------------------------------------------------------------------
    def add_protected_folder(self, folder_path: str | Path) -> list[str]:
        resolved = str(Path(folder_path).resolve())
        with self._lock:
            if resolved not in self._protected_folders:
                self._protected_folders.append(resolved)
                self._policy_version += 1
                self._persist_meta_locked()
                logger.info("Added Protected Folder (always Maximum policy): %s", resolved)
            return list(self._protected_folders)

    def remove_protected_folder(self, folder_path: str | Path, *, pin: Optional[str] = None) -> list[str]:
        resolved = str(Path(folder_path).resolve())
        with self._lock:
            self._require_pin_if_locked_locked(pin)
            self._protected_folders = [p for p in self._protected_folders if p != resolved]
            self._policy_version += 1
            self._persist_meta_locked()
            return list(self._protected_folders)

    def is_in_protected_folder(self, target_path: str | Path) -> bool:
        try:
            target = Path(target_path).resolve()
        except OSError:
            return False
        with self._lock:
            for folder in self._protected_folders:
                try:
                    fp = Path(folder).resolve()
                    if target == fp or fp in target.parents:
                        return True
                except OSError:
                    continue
        return False

    def resolve_effective_settings_for_path(self, target_path: str | Path) -> tuple[AdvancedSecurityLevel, LevelSettings]:
        """Return MAXIMUM settings for any file inside a Protected Folder, else global policy."""
        policy = self.get_policy()
        if self.is_in_protected_folder(target_path):
            if policy.active_level == AdvancedSecurityLevel.LOCKDOWN:
                return AdvancedSecurityLevel.LOCKDOWN, policy.settings
            return (
                AdvancedSecurityLevel.MAXIMUM,
                ADVANCED_LEVEL_PRESETS[AdvancedSecurityLevel.MAXIMUM].settings,
            )
        return policy.active_level, policy.settings

    # ------------------------------------------------------------------
    # Auto-Escalation (Optional, OFF by default)
    # ------------------------------------------------------------------
    def configure_auto_escalation(self, enabled: bool, *, duration_minutes: int = 30) -> SecurityPolicy:
        with self._lock:
            self._auto_esc_enabled = bool(enabled)
            self._auto_esc_duration_min = max(1, min(240, int(duration_minutes)))
            if not self._auto_esc_enabled and self._auto_esc_active:
                self._revert_escalation_locked(reason="Auto-escalation disabled by user")
            self._persist_meta_locked()
            return self.get_policy()

    def trigger_threat_auto_escalation(self, threat_summary: str) -> Optional[LevelChangeAudit]:
        """Temporarily elevate level (e.g., Standard -> Advanced) on threat detection if enabled."""
        with self._lock:
            self._expire_timers_locked()
            if not self._auto_esc_enabled:
                return None
            current = self._level_mgr.get_active_settings().active_level
            target = _ESCALATION_STEP.get(current, AdvancedSecurityLevel.ADVANCED)
            if target == current:
                return None

            original_str = self._auto_esc_original or current.value
            audit = self.switch_level(
                target,
                actor="auto_escalation",
                reason=f"Auto-escalated for {self._auto_esc_duration_min}m: {threat_summary}",
                confirmed_lower=True,
                double_confirmed_lockdown=False,
            )
            self._auto_esc_active = True
            self._auto_esc_original = original_str
            self._auto_esc_target = target.value
            self._auto_esc_expires = float(self._clock()) + (self._auto_esc_duration_min * 60.0)
            self._auto_esc_reason = threat_summary
            self._persist_meta_locked()
            logger.warning(
                "Auto-escalation activated: %s -> %s for %d min (%s)",
                original_str,
                target.value,
                self._auto_esc_duration_min,
                threat_summary,
            )
            return audit

    def check_auto_escalation_expiry(self) -> Optional[LevelChangeAudit]:
        """Revert temporary escalation back to original level once timer expires."""
        with self._lock:
            return self._expire_timers_locked()

    def cancel_auto_escalation(self) -> Optional[LevelChangeAudit]:
        """Immediately revert an active temporary escalation back to original level."""
        with self._lock:
            if not self._auto_esc_active:
                return None
            return self._revert_escalation_locked(reason="Auto-escalation canceled manually by user")

    # ------------------------------------------------------------------
    # Tray Quick-Switch: Temporary Pause Protection (15m / 1h / restart)
    # ------------------------------------------------------------------
    def pause_protection(self, duration_mode: str = "15m", *, pin: Optional[str] = None) -> SecurityPolicy:
        if duration_mode not in _PAUSE_DURATIONS_SEC:
            raise ValueError(f"Invalid pause duration {duration_mode!r}. Use: 15m, 1h, until_restart.")
        with self._lock:
            self._require_pin_if_locked_locked(pin)
            dur = _PAUSE_DURATIONS_SEC[duration_mode]
            self._pause_mode = duration_mode
            self._pause_until = (float(self._clock()) + dur) if dur is not None else None
            self._persist_meta_locked()
            logger.warning("Real-time protection temporarily paused (%s).", duration_mode)
            return self.get_policy()

    def resume_protection(self) -> SecurityPolicy:
        with self._lock:
            self._pause_mode = None
            self._pause_until = None
            self._persist_meta_locked()
            logger.info("Real-time protection resumed.")
            return self.get_policy()

    # ------------------------------------------------------------------
    # Internal Helpers
    # ------------------------------------------------------------------
    def _require_pin_if_locked_locked(self, pin: Optional[str]) -> None:
        snap = self._level_mgr.get_active_settings()
        if snap.active_level in (AdvancedSecurityLevel.LOCKDOWN, AdvancedSecurityLevel.MAXIMUM) and snap.pin_configured:
            if not pin or not self._level_mgr.verify_pin(pin):
                raise PinRequiredError("A valid security PIN is required in Maximum/Lockdown mode.")

    def _expire_timers_locked(self) -> Optional[LevelChangeAudit]:
        now = float(self._clock())
        if self._pause_mode is not None and self._pause_until is not None and now >= self._pause_until:
            self._pause_mode = None
            self._pause_until = None
            self._persist_meta_locked()
            logger.info("Protection pause window expired; protection automatically resumed.")
        if self._auto_esc_active and self._auto_esc_expires is not None and now >= self._auto_esc_expires:
            return self._revert_escalation_locked(reason="Auto-escalation timer expired")
        return None

    def _revert_escalation_locked(self, *, reason: str) -> Optional[LevelChangeAudit]:
        orig = self._auto_esc_original
        self._auto_esc_active = False
        self._auto_esc_original = None
        self._auto_esc_target = None
        self._auto_esc_expires = None
        self._auto_esc_reason = None
        if not orig or orig == AdvancedSecurityLevel.CUSTOM.value:
            self._persist_meta_locked()
            return None
        audit = self._level_mgr.set_level(orig, confirmed_lower=True)
        self._append_history_locked(
            PolicyChangeRecord(
                timestamp=audit.timestamp,
                actor="auto_escalation",
                previous_level=audit.previous_level.value,
                new_level=audit.active_level.value,
                reason=reason,
                changed_keys=tuple(c["setting"] for c in audit.changes),
            )
        )
        self._persist_meta_locked()
        logger.info("Auto-escalation reverted cleanly back to %s (%s).", orig, reason)
        return audit

    def _append_history_locked(self, rec: PolicyChangeRecord) -> None:
        self._history.append(rec)
        if len(self._history) > 200:
            self._history = self._history[-200:]

    def _load_meta(self) -> None:
        if not self._meta_path.exists():
            self._persist_meta_locked()
            return
        try:
            raw = json.loads(self._meta_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return
            self._policy_version = max(1, int(raw.get("policy_version", 1)))
            pb = str(raw.get("prompt_behavior", "ask_suspicious"))
            if pb in ("silent", "ask_suspicious", "prompt_all"):
                self._prompt_behavior = pb
            self._exclusions = [str(x) for x in raw.get("exclusions", []) if isinstance(x, str)]
            self._protected_folders = [str(x) for x in raw.get("protected_folders", []) if isinstance(x, str)]
            self._history = [
                PolicyChangeRecord.from_dict(item)
                for item in raw.get("history", [])
                if isinstance(item, dict)
            ]
            ae = raw.get("auto_escalation", {})
            if isinstance(ae, dict):
                self._auto_esc_enabled = bool(ae.get("enabled", False))
                self._auto_esc_duration_min = max(1, min(240, int(ae.get("duration_minutes", 30))))
        except (json.JSONDecodeError, ValueError, OSError) as exc:
            logger.warning("Failed reading policy_engine_v3 metadata (%s); resetting metadata safely.", exc)
            self._persist_meta_locked()

    def _persist_meta_locked(self) -> None:
        payload = {
            "schema_version": POLICY_SCHEMA_VERSION,
            "policy_version": self._policy_version,
            "prompt_behavior": self._prompt_behavior,
            "exclusions": self._exclusions,
            "protected_folders": self._protected_folders,
            "auto_escalation": {
                "enabled": self._auto_esc_enabled,
                "duration_minutes": self._auto_esc_duration_min,
            },
            "history": [rec.to_dict() for rec in self._history[-200:]],
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        tmp = self._meta_path.with_name(f"{self._meta_path.name}.tmp")
        tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, self._meta_path)
