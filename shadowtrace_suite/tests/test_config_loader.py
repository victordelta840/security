"""Unit tests for Phase 1 ConfigManager and ShadowTraceConfig schema validation."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from shadowtrace_suite.config import ConfigManager, SecurityLevel, ShadowTraceConfig


class TestConfigLoader(unittest.TestCase):
    """Covers defaults, corrupt JSON backup/recovery, bounds clamping, and atomic save."""

    def test_missing_config_creates_valid_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "shadowtrace_config.json"
            mgr = ConfigManager(cfg_path)
            res = mgr.load()
            self.assertFalse(res.reset_to_defaults)
            self.assertEqual(res.warnings, [])
            self.assertTrue(cfg_path.exists())
            self.assertEqual(res.config.protection.security_level, SecurityLevel.BALANCED)

    def test_corrupt_json_backs_up_and_resets_to_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "corrupt.json"
            cfg_path.write_text("{ invalid json !!", encoding="utf-8")

            mgr = ConfigManager(cfg_path)
            res = mgr.load()
            self.assertTrue(res.reset_to_defaults)
            self.assertIsNotNone(res.backup_path)
            self.assertTrue(res.backup_path.exists())  # type: ignore[union-attr]
            self.assertIn("reset to safe defaults", res.user_notice or "")

            # Persisted file must now parse cleanly as valid JSON
            reloaded = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(reloaded["schema_version"], 1)

    def test_invalid_fields_are_clamped_or_repaired(self) -> None:
        raw = {
            "schema_version": 999,
            "network": {"api_base_url": "ftp://evil.example", "request_timeout_sec": -5},
            "scanner": {"max_file_size_mb": 999999, "chunk_size_bytes": 12},
            "protection": {
                "security_level": "not-a-level",
                "auto_quarantine_min_confidence": 0.10,
            },
            "logging": {"level": "LOUD"},
        }
        cfg, warnings = ShadowTraceConfig.from_dict(raw)
        self.assertGreaterEqual(len(warnings), 6)
        self.assertEqual(cfg.network.api_base_url, "http://127.0.0.1:3000")
        self.assertEqual(cfg.network.request_timeout_sec, 1.0)
        self.assertEqual(cfg.scanner.max_file_size_mb, 2048)
        self.assertEqual(cfg.scanner.chunk_size_bytes, 4096)
        self.assertEqual(cfg.protection.security_level, SecurityLevel.BALANCED)
        self.assertEqual(cfg.protection.auto_quarantine_min_confidence, 0.75)
        self.assertEqual(cfg.logging.level, "INFO")

    def test_save_and_reload_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "roundtrip.json"
            mgr = ConfigManager(cfg_path)
            cfg = ShadowTraceConfig()
            cfg.protection.security_level = SecurityLevel.ADVANCED
            cfg.scanner.excluded_paths = ["/tmp/trusted"]
            mgr.save(cfg)

            loaded = mgr.load().config
            self.assertEqual(loaded.protection.security_level, SecurityLevel.ADVANCED)
            self.assertEqual(loaded.scanner.excluded_paths, ["/tmp/trusted"])


if __name__ == "__main__":
    unittest.main()
