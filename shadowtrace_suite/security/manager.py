"""Thread-safe SecurityLevelManager applying Basic/Balanced/Advanced profiles cleanly."""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from typing import Optional

from ..adapters import ProtectionAdapter
from ..config import ConfigManager, SecurityLevel, ShadowTraceConfig
from ..core.exceptions import AdapterConnectionError
from .profiles import SECURITY_PROFILES, SecurityProfile, get_profile
from .risk_scoring import RiskAssessment

logger = logging.getLogger("shadowtrace.security.manager")


@dataclass(slots=True)
class LevelSwitchResult:
    """Audit-friendly result of switching ShadowTrace's active security level."""

    previous_level: SecurityLevel
    active_level: SecurityLevel
    profile: SecurityProfile
    persisted: bool
    backend_synced: bool
    backend_notice: Optional[str] = None


class SecurityLevelManager:
    """Switches security profiles safely across config, shields, and backend policy."""

    def __init__(
        self,
        config: ShadowTraceConfig,
        config_manager: ConfigManager,
        protection_adapter: Optional[ProtectionAdapter] = None,
    ) -> None:
        self._config = config
        self._config_manager = config_manager
        self._protection = protection_adapter
        self._lock = threading.RLock()

    @property
    def current_level(self) -> SecurityLevel:
        with self._lock:
            return self._config.protection.security_level

    @property
    def current_profile(self) -> SecurityProfile:
        return get_profile(self.current_level)

    def list_profiles(self) -> list[SecurityProfile]:
        return [
            SECURITY_PROFILES[SecurityLevel.BASIC],
            SECURITY_PROFILES[SecurityLevel.BALANCED],
            SECURITY_PROFILES[SecurityLevel.ADVANCED],
        ]

    def set_level(
        self,
        target_level: SecurityLevel | str,
        *,
        sync_backend: bool = True,
        persist: bool = True,
    ) -> LevelSwitchResult:
        """Apply a validated security profile to local config, shields, and optional backend."""
        profile = get_profile(target_level)
        backend_synced = False
        backend_notice: Optional[str] = None
        persisted = False

        with self._lock:
            previous = self._config.protection.security_level
            self._config.protection.security_level = profile.level
            self._config.protection.lockfile_integrity_shield = profile.lockfile_integrity_shield
            self._config.protection.install_hook_guard = profile.install_hook_guard
            self._config.protection.typosquat_shield = profile.typosquat_shield
            self._config.protection.workflow_firewall = profile.workflow_firewall
            self._config.protection.auto_quarantine_min_confidence = (
                profile.auto_quarantine_min_confidence
            )
            self._config.protection.require_quarantine_confirmation = (
                profile.require_quarantine_confirmation
            )
            self._config.scanner.max_file_size_mb = profile.max_file_size_mb

            if persist:
                try:
                    self._config_manager.save(self._config)
                    persisted = True
                except OSError as exc:
                    logger.warning("Failed to persist security level change: %s", exc)

        if sync_backend and self._protection is not None and not self._config.safe_mode:
            try:
                self._protection.update_policy({"thresholds": profile.to_backend_thresholds()})
                backend_synced = True
            except AdapterConnectionError as exc:
                backend_notice = exc.user_message
                logger.info(
                    "Applied security level '%s' locally (backend offline: %s).",
                    profile.level.value,
                    exc.user_message,
                )

        logger.info(
            "Security level switched %s -> %s (persisted=%s, backend_synced=%s)",
            previous.value,
            profile.level.value,
            persisted,
            backend_synced,
        )
        return LevelSwitchResult(
            previous_level=previous,
            active_level=profile.level,
            profile=profile,
            persisted=persisted,
            backend_synced=backend_synced,
            backend_notice=backend_notice,
        )

    def should_auto_quarantine(
        self,
        assessment: RiskAssessment,
        *,
        is_whitelisted: bool = False,
        is_system_path: bool = False,
    ) -> bool:
        """Double-check false-positive safety before any automatic quarantine."""
        if is_whitelisted or is_system_path:
            return False
        profile = self.current_profile
        return (
            profile.auto_quarantine_enabled
            and assessment.eligible_for_auto_quarantine
            and assessment.final_score >= profile.auto_quarantine_min_confidence
        )
