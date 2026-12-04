"""Unit tests for Phase 1 QuarantineManager, PathGuard, and SHA-256 restore integrity."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from shadowtrace_suite.adapters.scanner_adapter import EICAR_SIGNATURE
from shadowtrace_suite.config.schema import ProtectionConfig, QuarantineConfig
from shadowtrace_suite.core import (
    PathGuard,
    PathValidationError,
    QuarantineConfirmationRequiredError,
    QuarantineError,
    QuarantineManager,
    SystemPathBlockedError,
)


class TestQuarantineAndPathSafety(unittest.TestCase):
    """Covers reversible quarantine, confirmation guards, SHA-256 tamper check, and OS protection."""

    def test_quarantine_requires_confirmation_then_restores_byte_identically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            target = tdir / "suspicious_eicar.txt"
            target.write_bytes(EICAR_SIGNATURE)

            guard = PathGuard(app_root=Path.cwd())
            qm = QuarantineManager(
                QuarantineConfig(quarantine_dir=str(tdir / "vault")),
                ProtectionConfig(require_quarantine_confirmation=True),
                guard,
            )

            # Must refuse without confirmation
            with self.assertRaises(QuarantineConfirmationRequiredError):
                qm.quarantine_file(target, reason="EICAR test", confidence=0.99, confirmed=False)
            self.assertTrue(target.exists())

            # Confirmed quarantine moves file to non-executable encrypted .stq + .meta.json
            entry = qm.quarantine_file(target, reason="EICAR test", confidence=0.99, confirmed=True)
            self.assertFalse(target.exists())
            payload_file = qm.vault_dir / entry.payload_filename
            self.assertTrue(payload_file.exists())
            self.assertNotIn(EICAR_SIGNATURE, payload_file.read_bytes())

            listed = qm.list_entries()
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0].quarantine_id, entry.quarantine_id)

            # Restore verifies SHA-256 and recovers exact original bytes
            restored = qm.restore_file(entry.quarantine_id)
            self.assertEqual(restored, target.resolve())
            self.assertEqual(restored.read_bytes(), EICAR_SIGNATURE)
            self.assertEqual(qm.list_entries(), [])

    def test_tampered_quarantine_payload_fails_restore_safely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            target = tdir / "sample.bin"
            target.write_bytes(b"original-safe-payload-bytes")

            guard = PathGuard(app_root=Path.cwd())
            qm = QuarantineManager(
                QuarantineConfig(quarantine_dir=str(tdir / "vault")),
                ProtectionConfig(),
                guard,
            )
            entry = qm.quarantine_file(target, reason="test", confidence=0.95, confirmed=True)
            payload_file = qm.vault_dir / entry.payload_filename
            raw = bytearray(payload_file.read_bytes())
            raw[-1] ^= 0xFF  # Flip final byte
            payload_file.write_bytes(bytes(raw))

            with self.assertRaises(QuarantineError):
                qm.restore_file(entry.quarantine_id)
            self.assertFalse(target.exists())

    def test_system_paths_app_folder_and_traversal_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            guard = PathGuard(app_root=Path.cwd(), excluded_paths=[str(tdir / "trusted")])

            with self.assertRaises(SystemPathBlockedError):
                guard.assert_allowed_for_action("/etc/hosts", action="quarantine")

            with self.assertRaises(SystemPathBlockedError):
                guard.assert_allowed_for_action(Path.cwd() / "server.ts", action="scan")

            with self.assertRaises(PathValidationError):
                guard.sanitize_path("../../escape.txt", base_dir=tdir)

            with self.assertRaises(PathValidationError):
                guard.sanitize_path("bad\x00file.txt")

            trusted_file = tdir / "trusted" / "ok.js"
            self.assertTrue(guard.is_excluded(trusted_file))


if __name__ == "__main__":
    unittest.main()
