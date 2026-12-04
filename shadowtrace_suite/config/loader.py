"""Thread-safe configuration loader with corruption recovery and atomic saves."""

from __future__ import annotations

import json
import logging
import os
import shutil
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from ..packaging.runtime_paths import get_default_config_path
from .schema import DEFAULT_CONFIG_FILENAME, ShadowTraceConfig

logger = logging.getLogger("shadowtrace.config")


@dataclass(slots=True)
class ConfigLoadResult:
    """Outcome of loading configuration, including user-facing recovery notices."""

    config: ShadowTraceConfig
    reset_to_defaults: bool = False
    warnings: list[str] = field(default_factory=list)
    user_notice: Optional[str] = None
    backup_path: Optional[Path] = None


class ConfigManager:
    """Loads, validates, repairs, and atomically persists ShadowTraceConfig."""

    def __init__(self, config_path: Optional[Path | str] = None) -> None:
        self._path = Path(config_path) if config_path is not None else get_default_config_path()
        self._lock = threading.RLock()

    @property
    def path(self) -> Path:
        return self._path

    def load(self) -> ConfigLoadResult:
        """Load config from disk, applying env overrides and corrupt-file recovery."""
        with self._lock:
            if not self._path.exists():
                cfg = self._apply_env_overrides(ShadowTraceConfig())
                self._safe_write(cfg)
                return ConfigLoadResult(config=cfg)

            try:
                raw_text = self._path.read_text(encoding="utf-8")
                parsed = json.loads(raw_text)
            except (json.JSONDecodeError, UnicodeDecodeError, PermissionError, OSError) as exc:
                logger.warning("Corrupted or unreadable config at %s: %s", self._path, exc)
                backup = self._backup_corrupt_file()
                cfg = self._apply_env_overrides(ShadowTraceConfig())
                self._safe_write(cfg)
                notice = (
                    f"Configuration file '{self._path.name}' was corrupted and has been reset to "
                    f"safe defaults."
                )
                if backup is not None:
                    notice += f" Previous file backed up to '{backup.name}'."
                return ConfigLoadResult(
                    config=cfg,
                    reset_to_defaults=True,
                    warnings=[f"Config parse error: {exc}"],
                    user_notice=notice,
                    backup_path=backup,
                )

            cfg, warnings = ShadowTraceConfig.from_dict(parsed)
            cfg = self._apply_env_overrides(cfg)
            user_notice: Optional[str] = None
            if warnings:
                logger.warning("Config validation repaired %d field(s): %s", len(warnings), warnings)
                self._safe_write(cfg)
                user_notice = (
                    f"Adjusted {len(warnings)} invalid setting(s) in '{self._path.name}' to safe values."
                )

            return ConfigLoadResult(
                config=cfg,
                reset_to_defaults=False,
                warnings=warnings,
                user_notice=user_notice,
            )

    def save(self, config: ShadowTraceConfig) -> None:
        """Atomically persist a validated configuration to disk."""
        with self._lock:
            validated, _ = ShadowTraceConfig.from_dict(config.to_dict())
            self._safe_write(validated)

    def _apply_env_overrides(self, cfg: ShadowTraceConfig) -> ShadowTraceConfig:
        """Apply optional non-secret runtime environment overrides."""
        env_url = os.environ.get("SHADOWTRACE_API_URL", "").strip()
        if env_url:
            raw = cfg.to_dict()
            raw["network"]["api_base_url"] = env_url
            updated, warnings = ShadowTraceConfig.from_dict(raw)
            if not warnings:
                cfg = updated
            else:
                logger.warning("Ignored invalid SHADOWTRACE_API_URL override: %s", warnings)

        if os.environ.get("SHADOWTRACE_SAFE_MODE", "").strip().lower() in ("1", "true", "yes"):
            cfg.safe_mode = True
        return cfg

    def _backup_corrupt_file(self) -> Optional[Path]:
        """Preserve a corrupted config file for inspection before overwriting."""
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup = self._path.with_name(f"{self._path.name}.corrupt.{stamp}")
        try:
            shutil.copy2(self._path, backup)
            return backup
        except OSError as exc:
            logger.error("Failed to back up corrupted config %s: %s", self._path, exc)
            return None

    def _safe_write(self, cfg: ShadowTraceConfig) -> None:
        """Write JSON via temporary sibling + atomic os.replace."""
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self._path.with_name(f"{self._path.name}.tmp")
            payload = json.dumps(cfg.to_dict(), indent=2, ensure_ascii=False)
            tmp_path.write_text(payload + "\n", encoding="utf-8")
            os.replace(tmp_path, self._path)
        except (PermissionError, OSError) as exc:
            logger.error("Unable to persist config to %s: %s", self._path, exc)
