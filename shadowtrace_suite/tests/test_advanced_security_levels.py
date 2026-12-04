"""Unit tests for Task 5 (Upgraded): 5-Level Security Presets, PIN Lock, Icons, Voice & CLI."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

from shadowtrace_suite.assets import ICON_REGISTRY, IconManager
from shadowtrace_suite.cli import EXIT_ERROR, EXIT_OK, run_cli
from shadowtrace_suite.security.advanced_levels import (
    ADVANCED_LEVEL_PRESETS,
    ENGINE_CAPABILITIES,
    AdvancedSecurityLevel,
    AdvancedSecurityLevelManager,
    DoubleConfirmationRequiredError,
    LevelRuntimeSnapshot,
    LoweringConfirmationRequiredError,
    PinRequiredError,
    SecurityLevelError,
    hash_pin,
    verify_pin,
)
from shadowtrace_suite.voice.intent_parser import CommandIntentParser, IntentStatus, IntentType


class TestAdvancedSecurityLevels(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cfg_path = self.root / "security_levels.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_default_starts_at_standard_and_persists_atomically(self) -> None:
        mgr = AdvancedSecurityLevelManager(self.cfg_path)
        snap = mgr.get_active_settings()
        self.assertEqual(snap.active_level, AdvancedSecurityLevel.STANDARD)
        self.assertFalse(snap.gaming_silent_mode)
        self.assertFalse(snap.settings.auto_quarantine_enabled)
        self.assertEqual(snap.settings.archive_scan_depth, 1)
        self.assertTrue(self.cfg_path.exists())

    def test_level_switching_and_what_changes_preview(self) -> None:
        mgr = AdvancedSecurityLevelManager(self.cfg_path)
        diff = mgr.preview_changes(AdvancedSecurityLevel.ADVANCED)
        changed_keys = {d["setting"] for d in diff}
        self.assertIn("deep_learning", changed_keys)
        self.assertIn("auto_quarantine_enabled", changed_keys)

        audit = mgr.set_level(AdvancedSecurityLevel.ADVANCED)
        self.assertEqual(audit.previous_level, AdvancedSecurityLevel.STANDARD)
        self.assertEqual(audit.active_level, AdvancedSecurityLevel.ADVANCED)
        self.assertEqual(audit.toast_message, "Security level set to Advanced")
        self.assertTrue(mgr.get_active_settings().settings.deep_learning)

        # Reload from disk to confirm persistence
        reloaded = AdvancedSecurityLevelManager(self.cfg_path)
        self.assertEqual(reloaded.get_active_settings().active_level, AdvancedSecurityLevel.ADVANCED)

    def test_atomic_rollback_on_apply_hook_failure(self) -> None:
        should_fail = {"flag": False}

        def _hook(snap: LevelRuntimeSnapshot) -> None:
            if should_fail["flag"]:
                raise RuntimeError("Simulated engine apply failure")

        mgr = AdvancedSecurityLevelManager(self.cfg_path, on_apply_hook=_hook)
        mgr.set_level(AdvancedSecurityLevel.ADVANCED)
        before_snap = mgr.get_active_settings()

        should_fail["flag"] = True
        with self.assertRaises(SecurityLevelError):
            mgr.set_level(AdvancedSecurityLevel.MAXIMUM)

        # Verify full rollback in memory and on disk
        after_snap = mgr.get_active_settings()
        self.assertEqual(after_snap.active_level, AdvancedSecurityLevel.ADVANCED)
        self.assertEqual(after_snap.settings, before_snap.settings)
        self.assertEqual(after_snap.updated_at, before_snap.updated_at)

    def test_corrupted_config_recovers_to_standard_with_backup(self) -> None:
        self.cfg_path.write_text("{corrupt json !!!", encoding="utf-8")
        mgr = AdvancedSecurityLevelManager(self.cfg_path)
        self.assertEqual(mgr.get_active_settings().active_level, AdvancedSecurityLevel.STANDARD)
        self.assertIsNotNone(mgr.recovery_notice)
        self.assertIn("Standard", mgr.recovery_notice or "")
        backups = list(self.root.glob("security_levels.json.corrupt.*"))
        self.assertEqual(len(backups), 1)

    def test_lowering_requires_confirmation_and_lockdown_requires_double_confirm(self) -> None:
        mgr = AdvancedSecurityLevelManager(self.cfg_path)
        mgr.set_level(AdvancedSecurityLevel.MAXIMUM)

        # Lowering without confirmation fails
        with self.assertRaises(LoweringConfirmationRequiredError):
            mgr.set_level(AdvancedSecurityLevel.BASIC, confirmed_lower=False)
        self.assertEqual(mgr.get_active_settings().active_level, AdvancedSecurityLevel.MAXIMUM)

        # Lockdown without double confirmation fails
        with self.assertRaises(DoubleConfirmationRequiredError):
            mgr.set_level(AdvancedSecurityLevel.LOCKDOWN, double_confirmed_lockdown=False)

        # Lockdown succeeds with double confirmation
        audit = mgr.set_level(AdvancedSecurityLevel.LOCKDOWN, double_confirmed_lockdown=True)
        self.assertEqual(audit.active_level, AdvancedSecurityLevel.LOCKDOWN)

    def test_salted_pbkdf2_pin_validation_and_never_stored_plaintext(self) -> None:
        salt1, h1 = hash_pin("2468")
        salt2, h2 = hash_pin("2468")
        self.assertNotEqual(salt1, salt2)
        self.assertNotEqual(h1, h2)
        self.assertTrue(verify_pin("2468", salt1, h1))
        self.assertFalse(verify_pin("9999", salt1, h1))

        mgr = AdvancedSecurityLevelManager(self.cfg_path)
        secret_pin = "839201"
        mgr.set_pin(secret_pin)
        mgr.set_level(AdvancedSecurityLevel.LOCKDOWN, double_confirmed_lockdown=True)

        # Plaintext PIN must NEVER appear in the persisted JSON file
        raw_disk = self.cfg_path.read_text(encoding="utf-8")
        self.assertNotIn(secret_pin, raw_disk)

        # Leaving Lockdown without PIN or wrong PIN must fail
        with self.assertRaises(PinRequiredError):
            mgr.set_level(AdvancedSecurityLevel.STANDARD, confirmed_lower=True)
        with self.assertRaises(PinRequiredError):
            mgr.set_level(AdvancedSecurityLevel.STANDARD, confirmed_lower=True, pin="000000")

        # Editing custom settings in Lockdown without PIN must fail
        with self.assertRaises(PinRequiredError):
            mgr.update_custom_setting("deep_learning", False)

        # Correct PIN unlocks leaving Lockdown
        audit = mgr.set_level(AdvancedSecurityLevel.STANDARD, confirmed_lower=True, pin=secret_pin)
        self.assertEqual(audit.active_level, AdvancedSecurityLevel.STANDARD)

    def test_custom_mode_detection_gaming_mode_and_unsupported_capabilities(self) -> None:
        mgr = AdvancedSecurityLevelManager(self.cfg_path)
        audit = mgr.update_custom_setting("deep_learning", True)
        self.assertEqual(audit.active_level, AdvancedSecurityLevel.CUSTOM)

        # Unsupported OS-level hooks cannot be enabled
        self.assertFalse(ENGINE_CAPABILITIES["behavior_monitor"][0])
        with self.assertRaises(SecurityLevelError):
            mgr.update_custom_setting("behavior_monitor", True)

        # Gaming/Silent mode works with any level
        snap = mgr.set_gaming_silent_mode(True)
        self.assertTrue(snap.gaming_silent_mode)
        self.assertEqual(snap.active_level, AdvancedSecurityLevel.CUSTOM)

        # Reset to Recommended returns cleanly to Standard
        reset_audit = mgr.reset_to_recommended()
        self.assertEqual(reset_audit.active_level, AdvancedSecurityLevel.STANDARD)

    def test_auto_quarantine_thresholds_and_exclusion_protections(self) -> None:
        mgr = AdvancedSecurityLevelManager(self.cfg_path)

        # Standard: auto-quarantine OFF (asks at >= 50)
        self.assertEqual(mgr.evaluate_auto_quarantine_action(95), "ask_user")
        self.assertEqual(mgr.evaluate_auto_quarantine_action(20), "allow")

        # Advanced: auto-quarantine >= 90
        mgr.set_level(AdvancedSecurityLevel.ADVANCED)
        self.assertEqual(mgr.evaluate_auto_quarantine_action(90), "auto_quarantine")
        self.assertEqual(mgr.evaluate_auto_quarantine_action(89), "ask_user")

        # Maximum: auto-quarantine >= 75, ask 50..74
        mgr.set_level(AdvancedSecurityLevel.MAXIMUM)
        self.assertEqual(mgr.evaluate_auto_quarantine_action(75), "auto_quarantine")
        self.assertEqual(mgr.evaluate_auto_quarantine_action(60), "ask_user")
        self.assertEqual(mgr.evaluate_auto_quarantine_action(40), "allow")

        # Lockdown: auto-quarantine >= 60, BUT whitelist & system paths ALWAYS return allow
        mgr.set_level(AdvancedSecurityLevel.LOCKDOWN, double_confirmed_lockdown=True)
        self.assertEqual(mgr.evaluate_auto_quarantine_action(60), "auto_quarantine")
        self.assertEqual(mgr.evaluate_auto_quarantine_action(99, is_whitelisted=True), "allow")
        self.assertEqual(mgr.evaluate_auto_quarantine_action(99, is_system_path=True), "allow")

    def test_icon_manager_assets_recoloring_and_missing_fallback(self) -> None:
        im = IconManager()
        # Every registered icon file must exist and contain valid <svg> markup
        for name in ICON_REGISTRY:
            svg_text = im.get_svg_markup(name, color="#22D3EE")
            self.assertIn("<svg", svg_text)
            self.assertIn("#22D3EE", svg_text)

        # Size snapping to 16 / 24 / 32 grid
        self.assertEqual(im.normalize_size(14), 16)
        self.assertEqual(im.normalize_size(22), 24)
        self.assertEqual(im.normalize_size(40), 32)

        # High contrast recoloring
        hc_im = IconManager(high_contrast=True)
        hc_svg = hc_im.get_svg_markup("level_standard")
        self.assertIn("#FFFFFF", hc_svg)

        # Missing / nonexistent icon name falls back gracefully without crashing
        fallback_svg = im.get_svg_markup("does_not_exist_icon_xyz")
        self.assertIn("<svg", fallback_svg)

        # Even if icons directory is empty/missing, inline fallback SVG never crashes
        empty_im = IconManager(icons_dir=self.root / "missing_icons_dir")
        inline_svg = empty_im.get_svg_markup("level_basic")
        self.assertIn("<svg", inline_svg)

    def test_voice_parser_supports_5_levels_and_level_query(self) -> None:
        parser = CommandIntentParser(debounce_seconds=0.0)
        q = parser.parse("which level am i on?", asr_confidence=0.95)
        self.assertEqual(q.status, IntentStatus.MATCHED)
        self.assertEqual(q.intent, IntentType.GET_SECURITY_LEVEL)

        for phrase, expected in (
            ("set security level to basic", "basic"),
            ("switch to standard mode", "standard"),
            ("set security level to maximum", "maximum"),
            ("activate lockdown", "lockdown"),
        ):
            res = parser.parse(phrase, asr_confidence=0.95)
            self.assertEqual(res.status, IntentStatus.MATCHED, msg=phrase)
            self.assertEqual(res.intent, IntentType.SET_SECURITY_LEVEL)
            self.assertEqual(res.parameters.get("level"), expected)

    def test_cli_level_show_and_set_json(self) -> None:
        cfg_file = self.root / "shadowtrace_config.json"

        out = io.StringIO()
        err = io.StringIO()
        rc = run_cli(["--config", str(cfg_file), "level", "--show", "--json"], stdout=out, stderr=err)
        self.assertEqual(rc, EXIT_OK)
        data = json.loads(out.getvalue())
        self.assertTrue(data["ok"])
        self.assertEqual(data["active_level"], "standard")

        # Upgrade to maximum
        out2 = io.StringIO()
        rc2 = run_cli(["--config", str(cfg_file), "level", "--set", "maximum", "--json"], stdout=out2, stderr=err)
        self.assertEqual(rc2, EXIT_OK)
        data2 = json.loads(out2.getvalue())
        self.assertEqual(data2["active_level"], "maximum")

        # Lowering to basic without --yes fails cleanly with EXIT_ERROR
        out3 = io.StringIO()
        rc3 = run_cli(["--config", str(cfg_file), "level", "--set", "basic", "--json"], stdout=out3, stderr=err)
        self.assertEqual(rc3, EXIT_ERROR)
        data3 = json.loads(out3.getvalue())
        self.assertEqual(data3["code"], "lowering_confirmation_required")

        # Lockdown without --confirm-lockdown fails cleanly
        out4 = io.StringIO()
        rc4 = run_cli(["--config", str(cfg_file), "level", "--set", "lockdown", "--yes", "--json"], stdout=out4, stderr=err)
        self.assertEqual(rc4, EXIT_ERROR)
        data4 = json.loads(out4.getvalue())
        self.assertEqual(data4["code"], "lockdown_confirmation_required")

        # Lockdown with both --yes and --confirm-lockdown succeeds
        out5 = io.StringIO()
        rc5 = run_cli(
            ["--config", str(cfg_file), "level", "--set", "lockdown", "--yes", "--confirm-lockdown", "--json"],
            stdout=out5,
            stderr=err,
        )
        self.assertEqual(rc5, EXIT_OK)
        data5 = json.loads(out5.getvalue())
        self.assertEqual(data5["active_level"], "lockdown")


if __name__ == "__main__":
    unittest.main()
