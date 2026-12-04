"""Task 9.10: USB & Removable Device Control (Insert Scan, Autorun Blocker, Lockdown Gate)."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path

from ..security.advanced_levels import AdvancedSecurityLevel

logger = logging.getLogger("shadowtrace.hardening.usb_control")

_SUSPICIOUS_USB_EXTS = frozenset({".exe", ".scr", ".bat", ".cmd", ".vbs", ".ps1", ".lnk"})


@dataclass(frozen=True, slots=True)
class UsbScanReport:
    device_id: str
    mount_path: str
    allowed: bool
    blocked_reason: str
    autorun_detected: bool
    suspicious_files: tuple[str, ...] = field(default_factory=tuple)


class UsbDeviceController:
    """Scans inserted removable drives, detects/blocks autorun.inf, and enforces Lockdown approval."""

    def __init__(self, *, enabled: bool = True) -> None:
        self.enabled = enabled
        self._approved_devices: set[str] = set()

    def approve_device(self, device_id: str) -> None:
        clean = device_id.strip()
        if clean:
            self._approved_devices.add(clean)

    def revoke_device(self, device_id: str) -> None:
        self._approved_devices.discard(device_id.strip())

    def inspect_drive(
        self,
        device_id: str,
        mount_path: str | Path,
        *,
        level: AdvancedSecurityLevel = AdvancedSecurityLevel.STANDARD,
    ) -> UsbScanReport:
        root = Path(mount_path)
        if not self.enabled:
            return UsbScanReport(device_id, str(root), True, "", False)

        # In Lockdown, unknown removable drives are blocked until explicitly approved by user
        if level == AdvancedSecurityLevel.LOCKDOWN and device_id not in self._approved_devices:
            logger.warning("Lockdown USB gate blocked unapproved device '%s'.", device_id)
            return UsbScanReport(
                device_id=device_id,
                mount_path=str(root),
                allowed=False,
                blocked_reason="Lockdown mode blocks unknown removable USB drives until explicitly approved.",
                autorun_detected=False,
            )

        autorun_found = False
        suspicious: list[str] = []
        if root.is_dir():
            try:
                for item in root.iterdir():
                    lower = item.name.lower()
                    if lower == "autorun.inf":
                        autorun_found = True
                        suspicious.append(str(item))
                    elif item.is_file() and item.suffix.lower() in _SUSPICIOUS_USB_EXTS:
                        suspicious.append(str(item))
            except OSError as exc:
                logger.warning("Could not enumerate USB mount %s: %s", root, exc)

        if autorun_found and level in (
            AdvancedSecurityLevel.ADVANCED,
            AdvancedSecurityLevel.MAXIMUM,
            AdvancedSecurityLevel.LOCKDOWN,
        ):
            return UsbScanReport(
                device_id=device_id,
                mount_path=str(root),
                allowed=False,
                blocked_reason="Blocked removable drive autorun.inf execution.",
                autorun_detected=True,
                suspicious_files=tuple(suspicious),
            )

        return UsbScanReport(
            device_id=device_id,
            mount_path=str(root),
            allowed=True,
            blocked_reason="",
            autorun_detected=autorun_found,
            suspicious_files=tuple(suspicious),
        )
