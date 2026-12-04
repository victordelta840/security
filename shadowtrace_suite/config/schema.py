"""Validated configuration schema and defaults for ShadowTrace Suite.

All fields have explicit types, safe defaults, and strict bounds checking so
corrupted or out-of-range user config files cannot destabilize the application.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import urlparse

from ..packaging.runtime_paths import get_default_log_file, get_default_quarantine_dir


DEFAULT_CONFIG_FILENAME = "shadowtrace_config.json"
CONFIG_SCHEMA_VERSION = 1


class SecurityLevel(str, Enum):
    """Supported ShadowTrace protection profiles (expanded in Phase 5)."""

    BASIC = "basic"
    BALANCED = "balanced"
    ADVANCED = "advanced"


def _as_bool(value: Any, default: bool, field_name: str, errors: list[str]) -> bool:
    if isinstance(value, bool):
        return value
    errors.append(f"'{field_name}' must be a boolean; defaulted to {default}.")
    return default


def _as_int(
    value: Any,
    default: int,
    minimum: int,
    maximum: int,
    field_name: str,
    errors: list[str],
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        errors.append(f"'{field_name}' must be an integer; defaulted to {default}.")
        return default
    if value < minimum or value > maximum:
        clamped = max(minimum, min(maximum, value))
        errors.append(
            f"'{field_name}' out of range [{minimum}, {maximum}]; clamped to {clamped}."
        )
        return clamped
    return value


def _as_float(
    value: Any,
    default: float,
    minimum: float,
    maximum: float,
    field_name: str,
    errors: list[str],
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        errors.append(f"'{field_name}' must be a number; defaulted to {default}.")
        return default
    fval = float(value)
    if fval < minimum or fval > maximum:
        clamped = max(minimum, min(maximum, fval))
        errors.append(
            f"'{field_name}' out of range [{minimum}, {maximum}]; clamped to {clamped}."
        )
        return clamped
    return round(fval, 4)


def _as_str_list(value: Any, default: list[str], field_name: str, errors: list[str]) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        errors.append(f"'{field_name}' must be a list of strings; defaulted.")
        return list(default)
    cleaned: list[str] = []
    for item in value[:200]:
        stripped = item.strip()
        if stripped and "\x00" not in stripped:
            cleaned.append(stripped)
    return cleaned


def _validate_api_url(value: Any, default: str, errors: list[str]) -> str:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"'network.api_base_url' must be a non-empty URL; defaulted to {default}.")
        return default
    candidate = value.strip().rstrip("/")
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        errors.append(
            f"'network.api_base_url' must use http/https with a valid host; defaulted to {default}."
        )
        return default
    return candidate


@dataclass(slots=True)
class NetworkConfig:
    """Connection settings for the untouched ShadowTrace Express API server."""

    api_base_url: str = "http://127.0.0.1:3000"
    request_timeout_sec: float = 15.0
    chat_stream_timeout_sec: float = 60.0
    offline_safe_mode_fallback: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "api_base_url": self.api_base_url,
            "request_timeout_sec": self.request_timeout_sec,
            "chat_stream_timeout_sec": self.chat_stream_timeout_sec,
            "offline_safe_mode_fallback": self.offline_safe_mode_fallback,
        }


@dataclass(slots=True)
class ScannerConfig:
    """Streaming file scan limits to prevent memory leaks and hangs."""

    chunk_size_bytes: int = 65_536
    max_file_size_mb: int = 50
    per_file_timeout_sec: float = 10.0
    max_workers: int = 2
    allow_system_paths: bool = False
    excluded_paths: list[str] = field(default_factory=list)
    excluded_extensions: list[str] = field(default_factory=lambda: [".iso", ".vmdk", ".vhdx"])

    def to_dict(self) -> dict[str, Any]:
        return {
            "chunk_size_bytes": self.chunk_size_bytes,
            "max_file_size_mb": self.max_file_size_mb,
            "per_file_timeout_sec": self.per_file_timeout_sec,
            "max_workers": self.max_workers,
            "allow_system_paths": self.allow_system_paths,
            "excluded_paths": list(self.excluded_paths),
            "excluded_extensions": list(self.excluded_extensions),
        }


@dataclass(slots=True)
class ProtectionConfig:
    """Real-time shield toggles and false-positive protection thresholds."""

    security_level: SecurityLevel = SecurityLevel.BALANCED
    lockfile_integrity_shield: bool = True
    install_hook_guard: bool = True
    typosquat_shield: bool = True
    workflow_firewall: bool = True
    auto_quarantine_min_confidence: float = 0.92
    require_quarantine_confirmation: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "security_level": self.security_level.value,
            "lockfile_integrity_shield": self.lockfile_integrity_shield,
            "install_hook_guard": self.install_hook_guard,
            "typosquat_shield": self.typosquat_shield,
            "workflow_firewall": self.workflow_firewall,
            "auto_quarantine_min_confidence": self.auto_quarantine_min_confidence,
            "require_quarantine_confirmation": self.require_quarantine_confirmation,
        }


@dataclass(slots=True)
class QuarantineConfig:
    """Protected reversible quarantine vault configuration."""

    quarantine_dir: str = field(default_factory=lambda: str(get_default_quarantine_dir()))
    max_quarantine_mb: int = 512

    def to_dict(self) -> dict[str, Any]:
        return {
            "quarantine_dir": self.quarantine_dir,
            "max_quarantine_mb": self.max_quarantine_mb,
        }


@dataclass(slots=True)
class LoggingConfig:
    """Rotating log file settings (stored in %APPDATA%/ShadowTrace/logs by default)."""

    log_file: str = field(default_factory=lambda: str(get_default_log_file()))
    level: str = "INFO"
    max_bytes: int = 5 * 1024 * 1024
    backup_count: int = 5

    def to_dict(self) -> dict[str, Any]:
        return {
            "log_file": self.log_file,
            "level": self.level,
            "max_bytes": self.max_bytes,
            "backup_count": self.backup_count,
        }


@dataclass(slots=True)
class ShadowTraceConfig:
    """Top-level validated configuration object for ShadowTrace Suite."""

    schema_version: int = CONFIG_SCHEMA_VERSION
    safe_mode: bool = False
    network: NetworkConfig = field(default_factory=NetworkConfig)
    scanner: ScannerConfig = field(default_factory=ScannerConfig)
    protection: ProtectionConfig = field(default_factory=ProtectionConfig)
    quarantine: QuarantineConfig = field(default_factory=QuarantineConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "safe_mode": self.safe_mode,
            "network": self.network.to_dict(),
            "scanner": self.scanner.to_dict(),
            "protection": self.protection.to_dict(),
            "quarantine": self.quarantine.to_dict(),
            "logging": self.logging.to_dict(),
        }

    @classmethod
    def from_dict(cls, raw: Any) -> tuple[ShadowTraceConfig, list[str]]:
        """Validate raw parsed JSON into a ShadowTraceConfig with warning list.

        Never raises on malformed nested values; instead repairs each field
        to a safe default and records a clear warning.
        """
        if not isinstance(raw, dict):
            return cls(), ["Root config payload must be a JSON object; reset to defaults."]

        errors: list[str] = []
        defaults = cls()

        schema_ver = _as_int(
            raw.get("schema_version", CONFIG_SCHEMA_VERSION),
            CONFIG_SCHEMA_VERSION,
            1,
            10,
            "schema_version",
            errors,
        )
        safe_mode = _as_bool(raw.get("safe_mode", False), False, "safe_mode", errors)

        net_raw = raw.get("network", {})
        if not isinstance(net_raw, dict):
            errors.append("'network' must be an object; reset to defaults.")
            net_raw = {}
        network = NetworkConfig(
            api_base_url=_validate_api_url(
                net_raw.get("api_base_url", defaults.network.api_base_url),
                defaults.network.api_base_url,
                errors,
            ),
            request_timeout_sec=_as_float(
                net_raw.get("request_timeout_sec", defaults.network.request_timeout_sec),
                defaults.network.request_timeout_sec,
                1.0,
                120.0,
                "network.request_timeout_sec",
                errors,
            ),
            chat_stream_timeout_sec=_as_float(
                net_raw.get("chat_stream_timeout_sec", defaults.network.chat_stream_timeout_sec),
                defaults.network.chat_stream_timeout_sec,
                5.0,
                300.0,
                "network.chat_stream_timeout_sec",
                errors,
            ),
            offline_safe_mode_fallback=_as_bool(
                net_raw.get("offline_safe_mode_fallback", True),
                True,
                "network.offline_safe_mode_fallback",
                errors,
            ),
        )

        scan_raw = raw.get("scanner", {})
        if not isinstance(scan_raw, dict):
            errors.append("'scanner' must be an object; reset to defaults.")
            scan_raw = {}
        scanner = ScannerConfig(
            chunk_size_bytes=_as_int(
                scan_raw.get("chunk_size_bytes", defaults.scanner.chunk_size_bytes),
                defaults.scanner.chunk_size_bytes,
                4_096,
                4 * 1024 * 1024,
                "scanner.chunk_size_bytes",
                errors,
            ),
            max_file_size_mb=_as_int(
                scan_raw.get("max_file_size_mb", defaults.scanner.max_file_size_mb),
                defaults.scanner.max_file_size_mb,
                1,
                2048,
                "scanner.max_file_size_mb",
                errors,
            ),
            per_file_timeout_sec=_as_float(
                scan_raw.get("per_file_timeout_sec", defaults.scanner.per_file_timeout_sec),
                defaults.scanner.per_file_timeout_sec,
                0.5,
                120.0,
                "scanner.per_file_timeout_sec",
                errors,
            ),
            max_workers=_as_int(
                scan_raw.get("max_workers", defaults.scanner.max_workers),
                defaults.scanner.max_workers,
                1,
                16,
                "scanner.max_workers",
                errors,
            ),
            allow_system_paths=_as_bool(
                scan_raw.get("allow_system_paths", False),
                False,
                "scanner.allow_system_paths",
                errors,
            ),
            excluded_paths=_as_str_list(
                scan_raw.get("excluded_paths", []),
                [],
                "scanner.excluded_paths",
                errors,
            ),
            excluded_extensions=_as_str_list(
                scan_raw.get("excluded_extensions", defaults.scanner.excluded_extensions),
                defaults.scanner.excluded_extensions,
                "scanner.excluded_extensions",
                errors,
            ),
        )

        prot_raw = raw.get("protection", {})
        if not isinstance(prot_raw, dict):
            errors.append("'protection' must be an object; reset to defaults.")
            prot_raw = {}
        raw_level = prot_raw.get("security_level", SecurityLevel.BALANCED.value)
        try:
            sec_level = SecurityLevel(str(raw_level).lower())
        except ValueError:
            errors.append(
                f"'protection.security_level' invalid ({raw_level!r}); defaulted to 'balanced'."
            )
            sec_level = SecurityLevel.BALANCED
        protection = ProtectionConfig(
            security_level=sec_level,
            lockfile_integrity_shield=_as_bool(
                prot_raw.get("lockfile_integrity_shield", True),
                True,
                "protection.lockfile_integrity_shield",
                errors,
            ),
            install_hook_guard=_as_bool(
                prot_raw.get("install_hook_guard", True),
                True,
                "protection.install_hook_guard",
                errors,
            ),
            typosquat_shield=_as_bool(
                prot_raw.get("typosquat_shield", True),
                True,
                "protection.typosquat_shield",
                errors,
            ),
            workflow_firewall=_as_bool(
                prot_raw.get("workflow_firewall", True),
                True,
                "protection.workflow_firewall",
                errors,
            ),
            auto_quarantine_min_confidence=_as_float(
                prot_raw.get("auto_quarantine_min_confidence", 0.92),
                0.92,
                0.75,
                0.99,
                "protection.auto_quarantine_min_confidence",
                errors,
            ),
            require_quarantine_confirmation=_as_bool(
                prot_raw.get("require_quarantine_confirmation", True),
                True,
                "protection.require_quarantine_confirmation",
                errors,
            ),
        )

        quar_raw = raw.get("quarantine", {})
        if not isinstance(quar_raw, dict):
            errors.append("'quarantine' must be an object; reset to defaults.")
            quar_raw = {}
        q_dir = quar_raw.get("quarantine_dir", defaults.quarantine.quarantine_dir)
        if not isinstance(q_dir, str) or not q_dir.strip() or "\x00" in q_dir:
            errors.append("'quarantine.quarantine_dir' invalid; defaulted.")
            q_dir = defaults.quarantine.quarantine_dir
        quarantine = QuarantineConfig(
            quarantine_dir=q_dir.strip(),
            max_quarantine_mb=_as_int(
                quar_raw.get("max_quarantine_mb", defaults.quarantine.max_quarantine_mb),
                defaults.quarantine.max_quarantine_mb,
                16,
                10_240,
                "quarantine.max_quarantine_mb",
                errors,
            ),
        )

        log_raw = raw.get("logging", {})
        if not isinstance(log_raw, dict):
            errors.append("'logging' must be an object; reset to defaults.")
            log_raw = {}
        log_file = log_raw.get("log_file", defaults.logging.log_file)
        if not isinstance(log_file, str) or not log_file.strip() or "\x00" in log_file:
            errors.append("'logging.log_file' invalid; defaulted to logs/shadowtrace.log.")
            log_file = defaults.logging.log_file
        raw_log_level = str(log_raw.get("level", "INFO")).upper()
        if raw_log_level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
            errors.append(f"'logging.level' invalid ({raw_log_level!r}); defaulted to INFO.")
            raw_log_level = "INFO"
        logging_cfg = LoggingConfig(
            log_file=log_file.strip(),
            level=raw_log_level,
            max_bytes=_as_int(
                log_raw.get("max_bytes", defaults.logging.max_bytes),
                defaults.logging.max_bytes,
                65_536,
                100 * 1024 * 1024,
                "logging.max_bytes",
                errors,
            ),
            backup_count=_as_int(
                log_raw.get("backup_count", defaults.logging.backup_count),
                defaults.logging.backup_count,
                1,
                20,
                "logging.backup_count",
                errors,
            ),
        )

        return (
            cls(
                schema_version=schema_ver,
                safe_mode=safe_mode,
                network=network,
                scanner=scanner,
                protection=protection,
                quarantine=quarantine,
                logging=logging_cfg,
            ),
            errors,
        )
