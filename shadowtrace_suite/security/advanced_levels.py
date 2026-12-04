"""Task 5 (Upgraded): 5 Quick Heal Security Levels + Custom + Gaming Mode + Salted PIN Lock.

Strictly configures existing engine sensitivity/behavior presets without inventing
new engines. Unsupported OS-level hooks (USB/email kernel hooks, unsigned-exec
blocking) are transparently flagged via `ENGINE_CAPABILITIES` so the UI displays
them disabled with a "Not available in current engine" tooltip.

Safety guarantees:
- Atomic level transitions with full rollback on failure (config write or callback error).
- Corrupted config JSON backs up, resets to STANDARD (Recommended), and notifies user.
- Lowering protection level requires explicit confirmation.
- Lockdown requires double confirmation to enable and salted PBKDF2-HMAC-SHA256 PIN to
  lower or edit settings (PIN is never stored or logged in plain text).
- Thread-safe immutable snapshots (`get_active_settings()`) for concurrent scanners.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import shutil
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Optional

from ..core.exceptions import ShadowTraceError

logger = logging.getLogger("shadowtrace.security.advanced_levels")

LEVEL_CONFIG_SCHEMA_VERSION = 1
_PBKDF2_ITERATIONS = 200_000

# Honest capability map reflecting what ShadowTrace's existing engines support today.
ENGINE_CAPABILITIES: dict[str, tuple[bool, str]] = {
    "signature_scan": (True, "Supported by static EICAR/IOC scanner"),
    "heuristic_scan": (True, "Supported by static AST & heuristic analyzer"),
    "aggressive_heuristics": (True, "Supported by strict policy threshold preset"),
    "deep_learning": (True, "Supported by Phase 6 ShadowTraceDLInference classifier"),
    "real_time_open_exec": (True, "Supported by ShadowTrace real-time shield toggles"),
    "real_time_create_modify": (True, "Supported by workspace file watcher preset"),
    "downloads_monitor": (True, "Supported by directory scanner watch preset"),
    "archive_scan_depth": (True, "Supported by bounded archive header/stream inspection"),
    "scheduled_scan": (True, "Supported by scheduled quick/full scan cadence"),
    "auto_quarantine": (True, "Supported by reversible QuarantineManager vault"),
    "behavior_monitor": (False, "Not available in current static-only engine"),
    "usb_monitor": (False, "Not available in current engine (requires OS kernel driver)"),
    "email_monitor": (False, "Not available in current engine (requires mail client plugin)"),
    "block_unsigned_exec": (False, "Not available in current engine (requires OS minifilter)"),
    "block_unknown_usb": (False, "Not available in current engine (requires OS device policy)"),
}


class AdvancedSecurityLevel(str, Enum):
    """Five Quick Heal–style presets plus Custom user-tuned mode."""

    BASIC = "basic"
    STANDARD = "standard"
    ADVANCED = "advanced"
    MAXIMUM = "maximum"
    LOCKDOWN = "lockdown"
    CUSTOM = "custom"


_LEVEL_RANK: dict[AdvancedSecurityLevel, int] = {
    AdvancedSecurityLevel.BASIC: 1,
    AdvancedSecurityLevel.STANDARD: 2,
    AdvancedSecurityLevel.ADVANCED: 3,
    AdvancedSecurityLevel.MAXIMUM: 4,
    AdvancedSecurityLevel.LOCKDOWN: 5,
    AdvancedSecurityLevel.CUSTOM: 3,
}


class SecurityLevelError(ShadowTraceError):
    """Base error for security level transitions."""


class LoweringConfirmationRequiredError(SecurityLevelError):
    """Raised when lowering protection level without explicit confirmation."""


class DoubleConfirmationRequiredError(SecurityLevelError):
    """Raised when activating Lockdown without double confirmation."""


class PinRequiredError(SecurityLevelError):
    """Raised when modifying or leaving Lockdown without a valid PIN."""


@dataclass(frozen=True, slots=True)
class LevelSettings:
    """Engine sensitivity and behavior toggles controlled by each preset."""

    signature_scan: bool = True
    heuristic_scan: bool = True
    aggressive_heuristics: bool = False
    deep_learning: bool = False
    behavior_monitor: bool = False
    real_time_open_exec: bool = True
    real_time_create_modify: bool = False
    downloads_monitor: bool = True
    usb_monitor: bool = False
    email_monitor: bool = False
    archive_scan_depth: int = 1  # 0..5
    scan_installers: bool = False
    block_unsigned_exec: bool = False
    block_unknown_usb: bool = False
    scheduled_scan: str = "none"  # none | daily_quick | weekly_full
    auto_quarantine_enabled: bool = False
    auto_quarantine_threshold: int = 100  # 0..100 risk score (>= threshold auto-quarantines)
    ask_user_min_threshold: int = 50      # 0..100 risk score (ask user in [ask, auto))
    settings_pin_locked: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Any) -> LevelSettings:
        if not isinstance(raw, dict):
            raise ValueError("LevelSettings payload must be a dict.")
        depth = max(0, min(5, int(raw.get("archive_scan_depth", 1))))
        sched = str(raw.get("scheduled_scan", "none"))
        if sched not in ("none", "daily_quick", "weekly_full"):
            sched = "none"
        aq_thresh = max(50, min(100, int(raw.get("auto_quarantine_threshold", 100))))
        ask_thresh = max(10, min(95, int(raw.get("ask_user_min_threshold", 50))))
        return cls(
            signature_scan=bool(raw.get("signature_scan", True)),
            heuristic_scan=bool(raw.get("heuristic_scan", True)),
            aggressive_heuristics=bool(raw.get("aggressive_heuristics", False)),
            deep_learning=bool(raw.get("deep_learning", False)),
            behavior_monitor=bool(raw.get("behavior_monitor", False)),
            real_time_open_exec=bool(raw.get("real_time_open_exec", True)),
            real_time_create_modify=bool(raw.get("real_time_create_modify", False)),
            downloads_monitor=bool(raw.get("downloads_monitor", True)),
            usb_monitor=bool(raw.get("usb_monitor", False)),
            email_monitor=bool(raw.get("email_monitor", False)),
            archive_scan_depth=depth,
            scan_installers=bool(raw.get("scan_installers", False)),
            block_unsigned_exec=bool(raw.get("block_unsigned_exec", False)),
            block_unknown_usb=bool(raw.get("block_unknown_usb", False)),
            scheduled_scan=sched,
            auto_quarantine_enabled=bool(raw.get("auto_quarantine_enabled", False)),
            auto_quarantine_threshold=aq_thresh,
            ask_user_min_threshold=ask_thresh,
            settings_pin_locked=bool(raw.get("settings_pin_locked", False)),
        )


@dataclass(frozen=True, slots=True)
class LevelPresetSpec:
    """UI metadata, accessibility colors/icons, meters, and settings for each preset."""

    level: AdvancedSecurityLevel
    name: str
    badge_label: str
    icon_name: str
    color_hex: str
    one_liner: str
    bullets: tuple[str, ...]
    performance_impact: int  # 1..5 bars
    performance_label: str
    protection_strength: int  # 1..5 bars
    warning_banner: Optional[str]
    voice_announcement: str
    settings: LevelSettings


ADVANCED_LEVEL_PRESETS: dict[AdvancedSecurityLevel, LevelPresetSpec] = {
    AdvancedSecurityLevel.BASIC: LevelPresetSpec(
        level=AdvancedSecurityLevel.BASIC,
        name="Basic",
        badge_label="BASIC",
        icon_name="level_basic",
        color_hex="#64748B",  # Grey-blue
        one_liner="Lightweight known-threat scanning with minimal CPU/RAM impact.",
        bullets=(
            "Signature & known-threat database detection only",
            "Real-time scan on file open/execute only",
            "Auto-quarantine OFF (always asks user first)",
        ),
        performance_impact=1,
        performance_label="Very Low",
        protection_strength=1,
        warning_banner=None,
        voice_announcement="Security level changed to Basic. Lightweight signature protection is active.",
        settings=LevelSettings(
            signature_scan=True,
            heuristic_scan=False,
            aggressive_heuristics=False,
            deep_learning=False,
            behavior_monitor=False,
            real_time_open_exec=True,
            real_time_create_modify=False,
            downloads_monitor=False,
            usb_monitor=False,
            email_monitor=False,
            archive_scan_depth=0,
            scan_installers=False,
            block_unsigned_exec=False,
            block_unknown_usb=False,
            scheduled_scan="none",
            auto_quarantine_enabled=False,
            auto_quarantine_threshold=100,
            ask_user_min_threshold=60,
            settings_pin_locked=False,
        ),
    ),
    AdvancedSecurityLevel.STANDARD: LevelPresetSpec(
        level=AdvancedSecurityLevel.STANDARD,
        name="Standard",
        badge_label="STANDARD · RECOMMENDED",
        icon_name="level_standard",
        color_hex="#10B981",  # Green
        one_liner="Recommended everyday Quick Heal balance of speed and detection.",
        bullets=(
            "Signature + basic heuristic static checks",
            "Real-time downloads monitoring & archive scan (depth 1)",
            "Auto-quarantine OFF (asks confirmation on flagged files)",
            "USB/email hooks shown disabled until OS drivers are added",
        ),
        performance_impact=2,
        performance_label="Low",
        protection_strength=2,
        warning_banner=None,
        voice_announcement="Security level changed to Standard. Recommended balanced protection is active.",
        settings=LevelSettings(
            signature_scan=True,
            heuristic_scan=True,
            aggressive_heuristics=False,
            deep_learning=False,
            behavior_monitor=False,
            real_time_open_exec=True,
            real_time_create_modify=False,
            downloads_monitor=True,
            usb_monitor=False,
            email_monitor=False,
            archive_scan_depth=1,
            scan_installers=False,
            block_unsigned_exec=False,
            block_unknown_usb=False,
            scheduled_scan="none",
            auto_quarantine_enabled=False,
            auto_quarantine_threshold=100,
            ask_user_min_threshold=50,
            settings_pin_locked=False,
        ),
    ),
    AdvancedSecurityLevel.ADVANCED: LevelPresetSpec(
        level=AdvancedSecurityLevel.ADVANCED,
        name="Advanced",
        badge_label="ADVANCED",
        icon_name="level_advanced",
        color_hex="#06B6D4",  # Cyan
        one_liner="Adds Deep Learning classifier, aggressive heuristics, and daily quick scans.",
        bullets=(
            "Everything in Standard + Deep Learning threat classifier",
            "Aggressive heuristics + archive scanning (depth 3)",
            "Auto-quarantine only for high-risk files (risk score >= 90)",
            "Scheduled daily quick scan enabled",
        ),
        performance_impact=3,
        performance_label="Medium",
        protection_strength=3,
        warning_banner=None,
        voice_announcement="Security level changed to Advanced. Deep-learning protection is now active.",
        settings=LevelSettings(
            signature_scan=True,
            heuristic_scan=True,
            aggressive_heuristics=True,
            deep_learning=True,
            behavior_monitor=False,
            real_time_open_exec=True,
            real_time_create_modify=False,
            downloads_monitor=True,
            usb_monitor=False,
            email_monitor=False,
            archive_scan_depth=3,
            scan_installers=False,
            block_unsigned_exec=False,
            block_unknown_usb=False,
            scheduled_scan="daily_quick",
            auto_quarantine_enabled=True,
            auto_quarantine_threshold=90,
            ask_user_min_threshold=50,
            settings_pin_locked=False,
        ),
    ),
    AdvancedSecurityLevel.MAXIMUM: LevelPresetSpec(
        level=AdvancedSecurityLevel.MAXIMUM,
        name="Maximum",
        badge_label="MAXIMUM · STRICT",
        icon_name="level_maximum",
        color_hex="#F97316",  # Orange
        one_liner="Strict create/modify scanning, deep archives (depth 5), and weekly full scans.",
        bullets=(
            "Everything in Advanced + scan on file create/modify/rename",
            "Deep Learning on every new script, executable & macro",
            "Archive depth 5 + installer inspection + weekly full scan",
            "Auto-quarantine risk >= 75; asks user for 50-74",
        ),
        performance_impact=4,
        performance_label="High",
        protection_strength=4,
        warning_banner="May produce more false positives.",
        voice_announcement="Security level changed to Maximum. Strict deep-learning and file monitoring are active.",
        settings=LevelSettings(
            signature_scan=True,
            heuristic_scan=True,
            aggressive_heuristics=True,
            deep_learning=True,
            behavior_monitor=False,
            real_time_open_exec=True,
            real_time_create_modify=True,
            downloads_monitor=True,
            usb_monitor=False,
            email_monitor=False,
            archive_scan_depth=5,
            scan_installers=True,
            block_unsigned_exec=False,
            block_unknown_usb=False,
            scheduled_scan="weekly_full",
            auto_quarantine_enabled=True,
            auto_quarantine_threshold=75,
            ask_user_min_threshold=50,
            settings_pin_locked=False,
        ),
    ),
    AdvancedSecurityLevel.LOCKDOWN: LevelPresetSpec(
        level=AdvancedSecurityLevel.LOCKDOWN,
        name="Lockdown",
        badge_label="LOCKDOWN · PARANOID",
        icon_name="level_lockdown",
        color_hex="#EF4444",  # Red
        one_liner="High-risk emergency mode with PIN-locked settings and strict auto-quarantine.",
        bullets=(
            "Everything in Maximum with tightest sensitivity",
            "Auto-quarantine for risk score >= 60 (reversible vault)",
            "Settings and exclusions locked behind a salted PIN",
            "Requires double confirmation to activate",
        ),
        performance_impact=5,
        performance_label="Very High",
        protection_strength=5,
        warning_banner="Paranoid Lockdown: High CPU impact and PIN required to lower settings.",
        voice_announcement="Security level changed to Lockdown. Maximum protection and PIN lock are now active.",
        settings=LevelSettings(
            signature_scan=True,
            heuristic_scan=True,
            aggressive_heuristics=True,
            deep_learning=True,
            behavior_monitor=False,
            real_time_open_exec=True,
            real_time_create_modify=True,
            downloads_monitor=True,
            usb_monitor=False,
            email_monitor=False,
            archive_scan_depth=5,
            scan_installers=True,
            block_unsigned_exec=False,
            block_unknown_usb=False,
            scheduled_scan="weekly_full",
            auto_quarantine_enabled=True,
            auto_quarantine_threshold=60,
            ask_user_min_threshold=40,
            settings_pin_locked=True,
        ),
    ),
}


def hash_pin(pin: str, *, salt_hex: Optional[str] = None) -> tuple[str, str]:
    """Hash a PIN with a cryptographically random salt using PBKDF2-HMAC-SHA256."""
    cleaned = pin.strip()
    if len(cleaned) < 4 or len(cleaned) > 32:
        raise ValueError("PIN must be between 4 and 32 characters.")
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", cleaned.encode("utf-8"), salt, _PBKDF2_ITERATIONS)
    return salt.hex(), digest.hex()


def verify_pin(pin: str, salt_hex: str, expected_hash_hex: str) -> bool:
    """Constant-time PIN verification against stored salt + PBKDF2 hash."""
    if not pin or not salt_hex or not expected_hash_hex:
        return False
    try:
        _, actual_hash = hash_pin(pin, salt_hex=salt_hex)
    except ValueError:
        return False
    return hmac.compare_digest(actual_hash, expected_hash_hex)


def diff_level_settings(current: LevelSettings, target: LevelSettings) -> list[dict[str, Any]]:
    """Compute a human-readable 'What changes?' diff between two LevelSettings."""
    cur = current.to_dict()
    tgt = target.to_dict()
    changes: list[dict[str, Any]] = []
    for key, new_val in tgt.items():
        old_val = cur.get(key)
        if old_val != new_val:
            supported, note = ENGINE_CAPABILITIES.get(key, (True, ""))
            changes.append(
                {
                    "setting": key,
                    "before": old_val,
                    "after": new_val,
                    "engine_supported": supported,
                    "note": note,
                }
            )
    return changes


@dataclass(frozen=True, slots=True)
class LevelRuntimeSnapshot:
    """Immutable thread-safe snapshot read by concurrent scanners without locks."""

    active_level: AdvancedSecurityLevel
    settings: LevelSettings
    gaming_silent_mode: bool
    pin_configured: bool
    updated_at: str


@dataclass(slots=True)
class LevelChangeAudit:
    """Result of an atomic security level or toggle transition."""

    previous_level: AdvancedSecurityLevel
    active_level: AdvancedSecurityLevel
    toast_message: str
    voice_announcement: str
    changes: list[dict[str, Any]] = field(default_factory=list)
    timestamp: str = ""


class AdvancedSecurityLevelManager:
    """Atomic, thread-safe, PIN-hardened manager for the 5 Security Levels + Custom + Gaming Mode."""

    def __init__(
        self,
        config_path: str | Path,
        *,
        on_apply_hook: Optional[Callable[[LevelRuntimeSnapshot], None]] = None,
    ) -> None:
        self._path = Path(config_path)
        self._lock = threading.RLock()
        self._on_apply_hook = on_apply_hook

        self._active_level = AdvancedSecurityLevel.STANDARD
        self._settings = ADVANCED_LEVEL_PRESETS[AdvancedSecurityLevel.STANDARD].settings
        self._gaming_silent_mode = False
        self._pin_salt_hex: Optional[str] = None
        self._pin_hash_hex: Optional[str] = None
        self._updated_at = datetime.now(timezone.utc).isoformat()
        self.recovery_notice: Optional[str] = None

        self._load_or_recover()

    def get_active_settings(self) -> LevelRuntimeSnapshot:
        """Return an immutable snapshot safe for concurrent scanner threads."""
        with self._lock:
            return LevelRuntimeSnapshot(
                active_level=self._active_level,
                settings=self._settings,
                gaming_silent_mode=self._gaming_silent_mode,
                pin_configured=bool(self._pin_salt_hex and self._pin_hash_hex),
                updated_at=self._updated_at,
            )

    def get_preset(self, level: AdvancedSecurityLevel | str) -> LevelPresetSpec:
        resolved = self._parse_level(level, allow_custom=False)
        return ADVANCED_LEVEL_PRESETS[resolved]

    def preview_changes(self, target_level: AdvancedSecurityLevel | str) -> list[dict[str, Any]]:
        """Power the 'What changes?' comparison panel before applying."""
        preset = self.get_preset(target_level)
        with self._lock:
            return diff_level_settings(self._settings, preset.settings)

    def set_pin(self, new_pin: str, *, current_pin: Optional[str] = None) -> None:
        """Set or update the salted PBKDF2 Lockdown PIN (never logged in plain text)."""
        with self._lock:
            if self._pin_hash_hex and self._pin_salt_hex:
                if not current_pin or not verify_pin(current_pin, self._pin_salt_hex, self._pin_hash_hex):
                    raise PinRequiredError("Current PIN is required and must be valid to change PIN.")
            salt_hex, hash_hex = hash_pin(new_pin)
            old_salt, old_hash = self._pin_salt_hex, self._pin_hash_hex
            try:
                self._pin_salt_hex = salt_hex
                self._pin_hash_hex = hash_hex
                self._persist_atomic()
            except OSError as exc:
                self._pin_salt_hex, self._pin_hash_hex = old_salt, old_hash
                raise SecurityLevelError(f"Failed to save security PIN: {exc}") from exc
            logger.info("Lockdown security PIN updated (salted PBKDF2 hash stored).")

    def verify_pin(self, pin: str) -> bool:
        with self._lock:
            if not self._pin_salt_hex or not self._pin_hash_hex:
                return False
            return verify_pin(pin, self._pin_salt_hex, self._pin_hash_hex)

    def set_gaming_silent_mode(self, enabled: bool) -> LevelRuntimeSnapshot:
        """Toggle Gaming / Silent Profile cleanly alongside any active security level."""
        with self._lock:
            prev = self._gaming_silent_mode
            prev_ts = self._updated_at
            try:
                self._gaming_silent_mode = bool(enabled)
                self._updated_at = datetime.now(timezone.utc).isoformat()
                snap = self.get_active_settings()
                if self._on_apply_hook is not None:
                    self._on_apply_hook(snap)
                self._persist_atomic()
                logger.info("Gaming/Silent mode set to %s at %s", self._gaming_silent_mode, self._updated_at)
                return snap
            except (RuntimeError, OSError, ValueError, SecurityLevelError) as exc:  # Roll back atomically on any hook/disk error
                self._gaming_silent_mode = prev
                self._updated_at = prev_ts
                raise SecurityLevelError(
                    "Could not update Gaming/Silent mode; previous setting restored.",
                    technical_detail=str(exc),
                ) from exc

    def set_level(
        self,
        target_level: AdvancedSecurityLevel | str,
        *,
        confirmed_lower: bool = False,
        double_confirmed_lockdown: bool = False,
        pin: Optional[str] = None,
    ) -> LevelChangeAudit:
        """Atomically switch to one of the 5 security levels with rollback on failure."""
        target = self._parse_level(target_level, allow_custom=False)
        preset = ADVANCED_LEVEL_PRESETS[target]

        with self._lock:
            previous = self._active_level
            prev_settings = self._settings
            prev_ts = self._updated_at

            # 1. PIN check when leaving Lockdown
            if previous == AdvancedSecurityLevel.LOCKDOWN and target != AdvancedSecurityLevel.LOCKDOWN:
                if self._pin_hash_hex and self._pin_salt_hex:
                    if not pin or not verify_pin(pin, self._pin_salt_hex, self._pin_hash_hex):
                        raise PinRequiredError(
                            "A valid Lockdown PIN is required before lowering or leaving Lockdown mode."
                        )

            # 2. Double confirmation before activating Lockdown
            if target == AdvancedSecurityLevel.LOCKDOWN and previous != AdvancedSecurityLevel.LOCKDOWN:
                if not double_confirmed_lockdown:
                    raise DoubleConfirmationRequiredError(
                        "Activating Lockdown requires double confirmation due to strict blocking and high CPU usage."
                    )

            # 3. Confirmation before lowering protection rank
            if _LEVEL_RANK[target] < _LEVEL_RANK[previous] and not confirmed_lower:
                raise LoweringConfirmationRequiredError(
                    f"Lowering protection from {previous.value.title()} to {target.value.title()} requires confirmation."
                )

            changes = diff_level_settings(prev_settings, preset.settings)
            now_iso = datetime.now(timezone.utc).isoformat()

            # Atomic apply with rollback
            try:
                self._active_level = target
                self._settings = preset.settings
                self._updated_at = now_iso
                snap = self.get_active_settings()
                if self._on_apply_hook is not None:
                    self._on_apply_hook(snap)
                self._persist_atomic()
            except (RuntimeError, OSError, ValueError, SecurityLevelError) as exc:
                self._active_level = previous
                self._settings = prev_settings
                self._updated_at = prev_ts
                logger.error(
                    "Atomic rollback: failed switching level %s -> %s (%s)",
                    previous.value,
                    target.value,
                    exc,
                )
                raise SecurityLevelError(
                    f"Failed to switch security level to {preset.name}; rolled back safely to {previous.value.title()}.",
                    technical_detail=str(exc),
                ) from exc

            # Never log PIN!
            logger.info(
                "Security level changed: %s -> %s at %s (%d setting(s) updated)",
                previous.value,
                target.value,
                now_iso,
                len(changes),
            )
            return LevelChangeAudit(
                previous_level=previous,
                active_level=target,
                toast_message=f"Security level set to {preset.name}",
                voice_announcement=preset.voice_announcement,
                changes=changes,
                timestamp=now_iso,
            )

    def update_custom_setting(
        self,
        setting_name: str,
        value: Any,
        *,
        pin: Optional[str] = None,
    ) -> LevelChangeAudit:
        """Update an individual toggle; automatically marks active_level as CUSTOM if it differs."""
        with self._lock:
            if self._active_level == AdvancedSecurityLevel.LOCKDOWN and self._pin_hash_hex and self._pin_salt_hex:
                if not pin or not verify_pin(pin, self._pin_salt_hex, self._pin_hash_hex):
                    raise PinRequiredError("Valid Lockdown PIN required to edit settings in Lockdown mode.")

            cur_dict = self._settings.to_dict()
            if setting_name not in cur_dict:
                raise ValueError(f"Unknown security setting: {setting_name!r}")

            supported, note = ENGINE_CAPABILITIES.get(setting_name, (True, ""))
            if not supported and bool(value):
                raise SecurityLevelError(f"Setting '{setting_name}' is not available: {note}")

            prev_level = self._active_level
            prev_settings = self._settings
            prev_ts = self._updated_at

            updated_dict = dict(cur_dict)
            updated_dict[setting_name] = value
            new_settings = LevelSettings.from_dict(updated_dict)

            # Detect whether new settings match an exact preset or become CUSTOM
            matched_level = AdvancedSecurityLevel.CUSTOM
            for lvl, spec in ADVANCED_LEVEL_PRESETS.items():
                if spec.settings == new_settings:
                    matched_level = lvl
                    break

            changes = diff_level_settings(prev_settings, new_settings)
            now_iso = datetime.now(timezone.utc).isoformat()
            try:
                self._active_level = matched_level
                self._settings = new_settings
                self._updated_at = now_iso
                snap = self.get_active_settings()
                if self._on_apply_hook is not None:
                    self._on_apply_hook(snap)
                self._persist_atomic()
            except (RuntimeError, OSError, ValueError, SecurityLevelError) as exc:
                self._active_level = prev_level
                self._settings = prev_settings
                self._updated_at = prev_ts
                raise SecurityLevelError(
                    "Failed updating custom security setting; previous state restored.",
                    technical_detail=str(exc),
                ) from exc

            logger.info(
                "Custom security setting updated: %s=%r -> active_level=%s at %s",
                setting_name,
                value,
                matched_level.value,
                now_iso,
            )
            return LevelChangeAudit(
                previous_level=prev_level,
                active_level=matched_level,
                toast_message=f"Security level set to {matched_level.value.title()}",
                voice_announcement=f"Security setting updated. Active profile is now {matched_level.value}.",
                changes=changes,
                timestamp=now_iso,
            )

    def reset_to_recommended(self, *, pin: Optional[str] = None) -> LevelChangeAudit:
        """Reset atomically to Standard (Recommended)."""
        return self.set_level(
            AdvancedSecurityLevel.STANDARD,
            confirmed_lower=True,
            pin=pin,
        )

    def evaluate_auto_quarantine_action(
        self,
        risk_score_0_100: float,
        *,
        is_whitelisted: bool = False,
        is_system_path: bool = False,
    ) -> str:
        """Return 'auto_quarantine' | 'ask_user' | 'allow' honoring exclusion & system-path guards."""
        if is_whitelisted or is_system_path:
            return "allow"
        snap = self.get_active_settings()
        score = max(0.0, min(100.0, float(risk_score_0_100)))
        if snap.settings.auto_quarantine_enabled and score >= snap.settings.auto_quarantine_threshold:
            return "auto_quarantine"
        if score >= snap.settings.ask_user_min_threshold:
            return "ask_user"
        return "allow"

    @staticmethod
    def _parse_level(raw: AdvancedSecurityLevel | str, *, allow_custom: bool) -> AdvancedSecurityLevel:
        if isinstance(raw, AdvancedSecurityLevel):
            lvl = raw
        else:
            try:
                lvl = AdvancedSecurityLevel(str(raw).strip().lower())
            except ValueError as exc:
                valid = ", ".join(l.value for l in AdvancedSecurityLevel if allow_custom or l != AdvancedSecurityLevel.CUSTOM)
                raise ValueError(f"Invalid security level {raw!r}. Choose: {valid}.") from exc
        if lvl == AdvancedSecurityLevel.CUSTOM and not allow_custom:
            raise ValueError("Cannot directly select 'custom' preset; adjust individual toggles instead.")
        return lvl

    def _load_or_recover(self) -> None:
        if not self._path.exists():
            self._persist_atomic()
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or raw.get("schema_version") != LEVEL_CONFIG_SCHEMA_VERSION:
                raise ValueError("Invalid security-level config schema_version.")
            lvl = AdvancedSecurityLevel(str(raw["active_level"]).lower())
            settings = LevelSettings.from_dict(raw["settings"])
            self._active_level = lvl
            self._settings = settings
            self._gaming_silent_mode = bool(raw.get("gaming_silent_mode", False))
            self._pin_salt_hex = raw.get("pin_salt_hex") or None
            self._pin_hash_hex = raw.get("pin_hash_hex") or None
            self._updated_at = str(raw.get("updated_at") or datetime.now(timezone.utc).isoformat())
        except (json.JSONDecodeError, KeyError, ValueError, TypeError, OSError) as exc:
            logger.warning("Corrupted security level config at %s (%s); resetting to Standard.", self._path, exc)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup = self._path.with_name(f"{self._path.name}.corrupt.{stamp}")
            try:
                shutil.copy2(self._path, backup)
            except OSError:
                backup = None
            self._active_level = AdvancedSecurityLevel.STANDARD
            self._settings = ADVANCED_LEVEL_PRESETS[AdvancedSecurityLevel.STANDARD].settings
            self._gaming_silent_mode = False
            self._pin_salt_hex = None
            self._pin_hash_hex = None
            self._updated_at = datetime.now(timezone.utc).isoformat()
            self._persist_atomic()
            self.recovery_notice = (
                "Security level configuration was corrupted and has been reset to Standard (Recommended)."
            )
            if backup is not None:
                self.recovery_notice += f" Backup saved as '{backup.name}'."

    def _persist_atomic(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": LEVEL_CONFIG_SCHEMA_VERSION,
            "active_level": self._active_level.value,
            "settings": self._settings.to_dict(),
            "gaming_silent_mode": self._gaming_silent_mode,
            "pin_salt_hex": self._pin_salt_hex,
            "pin_hash_hex": self._pin_hash_hex,
            "updated_at": self._updated_at,
        }
        tmp = self._path.with_name(f"{self._path.name}.tmp")
        tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, self._path)
