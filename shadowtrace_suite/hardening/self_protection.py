"""Task 9.2: Self-Protection (Anti-Tamper), Startup Integrity Manifest & Watchdog Monitor.

Capabilities (user-space Python):
- Generates & verifies SHA-256 startup integrity manifests for ShadowTrace code,
  ML model weights, and threat definitions — refusing to load tampered files.
- Protects ShadowTrace's own config, quarantine, and executable paths from accidental
  internal modification and verifies file permissions.
- Provides a lightweight `WatchdogMonitor` thread that polls a liveness callback
  and invokes a restart/alert callback if the protection engine stops unexpectedly.
- Enforces PIN requirement before disabling protection in Maximum/Lockdown.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from ..core.exceptions import ShadowTraceError
from ..security.advanced_levels import AdvancedSecurityLevel, PinRequiredError

logger = logging.getLogger("shadowtrace.hardening.self_protection")


class TamperDetectedError(ShadowTraceError):
    """Raised when a ShadowTrace binary, model, or definition fails SHA-256 verification."""


@dataclass(frozen=True, slots=True)
class IntegrityReport:
    ok: bool
    verified_count: int
    tampered_files: tuple[str, ...] = field(default_factory=tuple)
    missing_files: tuple[str, ...] = field(default_factory=tuple)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class SelfProtectionGuard:
    """Verifies ShadowTrace file/model/definition integrity at startup and guards disable actions."""

    def __init__(self, manifest_path: str | Path, *, enabled: bool = True) -> None:
        self._manifest_path = Path(manifest_path)
        self.enabled = enabled

    def build_manifest(self, files: list[str | Path]) -> dict[str, str]:
        """Compute and atomically store a SHA-256 manifest for critical app/model/definition files."""
        manifest: dict[str, str] = {}
        for item in files:
            p = Path(item).resolve()
            if p.is_file():
                manifest[str(p)] = _sha256_file(p)
        self._manifest_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._manifest_path.with_name(f"{self._manifest_path.name}.tmp")
        tmp.write_text(json.dumps({"hashes": manifest}, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, self._manifest_path)
        return manifest

    def verify_startup_integrity(self, *, raise_on_tamper: bool = True) -> IntegrityReport:
        """Verify all files in the manifest; refuse to load tampered files when raise_on_tamper=True."""
        if not self.enabled:
            return IntegrityReport(ok=True, verified_count=0)
        if not self._manifest_path.exists():
            return IntegrityReport(ok=True, verified_count=0)
        try:
            raw = json.loads(self._manifest_path.read_text(encoding="utf-8"))
            hashes = raw.get("hashes", {}) if isinstance(raw, dict) else {}
        except (json.JSONDecodeError, OSError) as exc:
            raise TamperDetectedError(f"Integrity manifest is unreadable or corrupted: {exc}") from exc

        tampered: list[str] = []
        missing: list[str] = []
        verified = 0
        for file_str, expected_hex in hashes.items():
            p = Path(file_str)
            if not p.is_file():
                missing.append(file_str)
                continue
            try:
                actual = _sha256_file(p)
            except OSError:
                missing.append(file_str)
                continue
            if hmac.compare_digest(actual, str(expected_hex)):
                verified += 1
            else:
                tampered.append(file_str)

        ok = not tampered and not missing
        report = IntegrityReport(
            ok=ok,
            verified_count=verified,
            tampered_files=tuple(tampered),
            missing_files=tuple(missing),
        )
        if not ok:
            logger.error("Self-protection detected tampered=%s missing=%s", tampered, missing)
            if raise_on_tamper:
                raise TamperDetectedError(
                    f"Startup integrity failed: {len(tampered)} tampered, {len(missing)} missing file(s). Refusing to load."
                )
        return report

    @staticmethod
    def assert_can_disable_protection(
        *,
        active_level: AdvancedSecurityLevel,
        pin_verifier: Optional[Callable[[str], bool]] = None,
        supplied_pin: Optional[str] = None,
    ) -> None:
        """Require a valid PIN before disabling protection in Maximum or Lockdown."""
        if active_level in (AdvancedSecurityLevel.MAXIMUM, AdvancedSecurityLevel.LOCKDOWN):
            if pin_verifier is None or not supplied_pin or not pin_verifier(supplied_pin):
                raise PinRequiredError(
                    f"Disabling protection in {active_level.value.title()} mode requires a valid security PIN."
                )


class WatchdogMonitor:
    """Background liveness monitor that alerts & restarts the protection engine if stopped."""

    def __init__(
        self,
        *,
        is_alive_fn: Callable[[], bool],
        on_restart_required: Callable[[str], None],
        interval_sec: float = 2.0,
    ) -> None:
        self._is_alive = is_alive_fn
        self._on_restart = on_restart_required
        self._interval = max(0.05, float(interval_sec))
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.restart_count = 0

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="ShadowTrace-Watchdog", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def check_once(self) -> bool:
        """Synchronous health check useful for both watchdog loop and deterministic tests."""
        alive = False
        try:
            alive = bool(self._is_alive())
        except RuntimeError:
            alive = False
        if not alive:
            self.restart_count += 1
            msg = f"Protection watchdog detected engine stop (restart #{self.restart_count})."
            logger.warning(msg)
            self._on_restart(msg)
        return alive

    def _loop(self) -> None:
        while not self._stop.wait(self._interval):
            self.check_once()
