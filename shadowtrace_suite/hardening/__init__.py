"""Task 9: Defense-in-Depth Hardening Suite — Modular Layers behind a Single Adapter."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from ..security.advanced_levels import AdvancedSecurityLevel
from .anti_ransomware import (
    SUSPICIOUS_RANSOM_EXTENSIONS,
    AntiRansomwareGuard,
    CanaryManager,
    EncryptedRollbackVault,
    FileActivityEvent,
    RansomwareAlert,
    compute_shannon_entropy,
)
from .cloud_reputation import CloudHashReputationClient, HashReputationResult
from .persistence_monitor import PersistenceAudit, PersistenceChange, PersistenceMonitor
from .process_scanner import ProcessFinding, ProcessInfo, ProcessMemoryScanner
from .reporting_fp import (
    DetectionAuditEvent,
    FalsePositiveReport,
    ReportingAndFalsePositiveManager,
)
from .script_monitor import ScriptAndLolbinMonitor, ScriptInspectionResult
from .secure_updater import SecureUpdater, UpdateRecord, UpdateVerificationError
from .self_protection import IntegrityReport, SelfProtectionGuard, TamperDetectedError, WatchdogMonitor
from .usb_device_control import UsbDeviceController, UsbScanReport
from .verdict_engine import DEFAULT_LAYER_WEIGHTS, LayerSignal, MultiLayerVerdict, MultiLayerVerdictEngine
from .web_network_guard import OutboundAlert, UrlReputationVerdict, WebNetworkGuard


class DefenseInDepthSuite:
    """Unified adapter orchestrating all 11 hardening modules switchably per security level."""

    def __init__(
        self,
        data_dir: str | Path,
        *,
        update_signing_secret: str = "shadowtrace-dev-signing-key",
    ) -> None:
        root = Path(data_dir)
        root.mkdir(parents=True, exist_ok=True)
        self.verdict_engine = MultiLayerVerdictEngine()
        self.self_protection = SelfProtectionGuard(root / "startup_manifest.json")
        self.anti_ransomware = AntiRansomwareGuard()
        self.rollback_vault = EncryptedRollbackVault(root / "ransomware_rollback")
        self.script_monitor = ScriptAndLolbinMonitor()
        self.persistence_monitor = PersistenceMonitor(backup_dir=root / "persistence_backups")
        self.process_scanner = ProcessMemoryScanner()
        self.web_network_guard = WebNetworkGuard()
        self.cloud_reputation = CloudHashReputationClient(enabled=False)
        self.secure_updater = SecureUpdater(root / "updates", verification_secret=update_signing_secret)
        self.usb_controller = UsbDeviceController()
        self.reporting = ReportingAndFalsePositiveManager(root / "reports")

    def apply_security_level(self, level: AdvancedSecurityLevel) -> None:
        """Toggle defense-in-depth hardening layers cleanly to match the active security level."""
        is_basic = level == AdvancedSecurityLevel.BASIC
        is_advanced_plus = level in (
            AdvancedSecurityLevel.ADVANCED,
            AdvancedSecurityLevel.MAXIMUM,
            AdvancedSecurityLevel.LOCKDOWN,
        )
        self.anti_ransomware.enabled = not is_basic
        self.script_monitor.enabled = not is_basic
        self.persistence_monitor.enabled = is_advanced_plus
        self.process_scanner.enabled = is_advanced_plus
        self.web_network_guard.enabled = True
        self.usb_controller.enabled = not is_basic

    def get_module_states(self) -> dict[str, bool]:
        return {
            "verdict_engine": self.verdict_engine.enabled,
            "self_protection": self.self_protection.enabled,
            "anti_ransomware": self.anti_ransomware.enabled,
            "script_monitor": self.script_monitor.enabled,
            "persistence_monitor": self.persistence_monitor.enabled,
            "process_scanner": self.process_scanner.enabled,
            "web_network_guard": self.web_network_guard.enabled,
            "cloud_reputation": self.cloud_reputation.enabled,
            "secure_updater": self.secure_updater.enabled,
            "usb_controller": self.usb_controller.enabled,
        }


__all__ = [
    "AntiRansomwareGuard",
    "CanaryManager",
    "CloudHashReputationClient",
    "DEFAULT_LAYER_WEIGHTS",
    "DefenseInDepthSuite",
    "DetectionAuditEvent",
    "EncryptedRollbackVault",
    "FalsePositiveReport",
    "FileActivityEvent",
    "HashReputationResult",
    "IntegrityReport",
    "LayerSignal",
    "MultiLayerVerdict",
    "MultiLayerVerdictEngine",
    "OutboundAlert",
    "PersistenceAudit",
    "PersistenceChange",
    "PersistenceMonitor",
    "ProcessFinding",
    "ProcessInfo",
    "ProcessMemoryScanner",
    "RansomwareAlert",
    "ReportingAndFalsePositiveManager",
    "SUSPICIOUS_RANSOM_EXTENSIONS",
    "ScriptAndLolbinMonitor",
    "ScriptInspectionResult",
    "SecureUpdater",
    "SelfProtectionGuard",
    "TamperDetectedError",
    "UpdateRecord",
    "UpdateVerificationError",
    "UrlReputationVerdict",
    "UsbDeviceController",
    "UsbScanReport",
    "WatchdogMonitor",
    "WebNetworkGuard",
    "compute_shannon_entropy",
]
