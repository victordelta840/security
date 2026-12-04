"""Unit tests for Task 5 (V3) Policy Engine, Security Score/Advisor, Matrix, & Task 8 Dual Themes."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from shadowtrace_suite.gui import THEME_SPECS, VALID_THEMES, build_dual_theme_qss
from shadowtrace_suite.security import (
    PROTECTION_MATRIX_ROWS,
    AdvancedSecurityLevel,
    PinRequiredError,
    PolicyEngine,
    PolicySignatureError,
    compute_security_score,
)


class TestPolicyV3AndThemes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.now = [1_700_000_000.0]

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _clock(self) -> float:
        return self.now[0]

    def test_signed_policy_export_import_and_tamper_rejection(self) -> None:
        engine = PolicyEngine(self.root / "p1", clock=self._clock)
        engine.switch_level(AdvancedSecurityLevel.ADVANCED, actor="gui", reason="Test upgrade")
        docs = self.root / "Documents"
        docs.mkdir()
        engine.add_protected_folder(docs)

        secret = "shadowtrace-policy-hmac-secret"
        bundle = engine.export_signed_policy(secret)

        # Import into fresh PolicyEngine instance
        engine2 = PolicyEngine(self.root / "p2", clock=self._clock)
        imported = engine2.import_signed_policy(bundle, secret)
        self.assertEqual(imported.active_level, AdvancedSecurityLevel.ADVANCED)
        self.assertTrue(engine2.is_in_protected_folder(docs / "tax.pdf"))

        # Tampered bundle must fail HMAC verification
        tampered = json.loads(bundle)
        tampered["policy"]["active_level"] = "basic"
        with self.assertRaises(PolicySignatureError):
            engine2.import_signed_policy(json.dumps(tampered), secret)

        # Wrong secret must fail verification
        with self.assertRaises(PolicySignatureError):
            engine2.import_signed_policy(bundle, "wrong-secret-key")

    def test_change_history_and_one_click_revert(self) -> None:
        engine = PolicyEngine(self.root / "hist", clock=self._clock)
        engine.switch_level(AdvancedSecurityLevel.ADVANCED, actor="cli", reason="CLI change")
        engine.switch_level(AdvancedSecurityLevel.MAXIMUM, actor="voice", reason="Voice change")

        hist = engine.get_change_history()
        self.assertGreaterEqual(len(hist), 2)
        self.assertEqual(hist[0].actor, "voice")
        self.assertEqual(hist[0].new_level, "maximum")

        reverted = engine.revert_to_previous()
        self.assertEqual(reverted.active_level, AdvancedSecurityLevel.ADVANCED)
        self.assertEqual(engine.get_change_history()[0].actor, "revert")

    def test_per_folder_maximum_protection_regardless_of_global_level(self) -> None:
        engine = PolicyEngine(self.root / "pf", clock=self._clock)
        engine.switch_level(AdvancedSecurityLevel.BASIC, confirmed_lower=True)
        photos = self.root / "Photos"
        photos.mkdir()
        engine.add_protected_folder(photos)

        lvl_inside, settings_inside = engine.resolve_effective_settings_for_path(photos / "family.jpg")
        lvl_outside, settings_outside = engine.resolve_effective_settings_for_path(self.root / "temp.txt")

        self.assertEqual(lvl_inside, AdvancedSecurityLevel.MAXIMUM)
        self.assertTrue(settings_inside.deep_learning)
        self.assertEqual(settings_inside.auto_quarantine_threshold, 75)
        self.assertEqual(lvl_outside, AdvancedSecurityLevel.BASIC)
        self.assertFalse(settings_outside.deep_learning)

    def test_auto_escalation_off_by_default_then_temporary_raise_and_revert(self) -> None:
        engine = PolicyEngine(self.root / "ae", clock=self._clock)
        # OFF by default -> does not escalate
        self.assertFalse(engine.get_policy().auto_escalation.enabled)
        self.assertIsNone(engine.trigger_threat_auto_escalation("EICAR detected"))
        self.assertEqual(engine.get_policy().active_level, AdvancedSecurityLevel.STANDARD)

        # Enable 30-min auto-escalation
        engine.configure_auto_escalation(True, duration_minutes=30)
        audit = engine.trigger_threat_auto_escalation("Ransomware canary hit")
        self.assertIsNotNone(audit)
        self.assertEqual(engine.get_policy().active_level, AdvancedSecurityLevel.ADVANCED)
        self.assertTrue(engine.get_policy().auto_escalation.active)

        # Advance virtual clock past 30 minutes -> automatically reverts back to Standard
        self.now[0] += 31 * 60.0
        reverted = engine.check_auto_escalation_expiry()
        self.assertIsNotNone(reverted)
        self.assertEqual(engine.get_policy().active_level, AdvancedSecurityLevel.STANDARD)
        self.assertFalse(engine.get_policy().auto_escalation.active)

    def test_tray_pause_protection_and_lockdown_pin_enforcement(self) -> None:
        engine = PolicyEngine(self.root / "pause", clock=self._clock)
        engine.pause_protection("15m")
        self.assertTrue(engine.get_policy().protection_paused)

        # Expires automatically after 15m
        self.now[0] += 16 * 60.0
        self.assertFalse(engine.get_policy().protection_paused)

        # In Lockdown with PIN configured, pause requires valid PIN
        engine.level_manager.set_pin("554433")
        engine.switch_level(AdvancedSecurityLevel.LOCKDOWN, double_confirmed_lockdown=True)
        with self.assertRaises(PinRequiredError):
            engine.pause_protection("1h")
        pol = engine.pause_protection("1h", pin="554433")
        self.assertTrue(pol.protection_paused)
        engine.resume_protection()
        self.assertFalse(engine.get_policy().protection_paused)

    def test_security_score_advisor_and_protection_matrix(self) -> None:
        engine = PolicyEngine(self.root / "score", clock=self._clock)
        docs = self.root / "Docs"
        docs.mkdir()
        engine.add_protected_folder(docs)
        pol = engine.get_policy()

        healthy = compute_security_score(
            policy=pol,
            active_shields=4,
            total_shields=4,
            definitions_age_days=1,
            last_scan_age_days=1,
            pending_threats=0,
            audit_chain_valid=True,
        )
        self.assertEqual(healthy.score, 100)
        self.assertEqual(healthy.band, "protected")
        self.assertEqual(healthy.banner_title, "You are protected")

        risky = compute_security_score(
            policy=pol,
            active_shields=2,
            total_shields=4,
            definitions_age_days=9,
            last_scan_age_days=12,
            pending_threats=2,
            audit_chain_valid=True,
        )
        self.assertEqual(risky.band, "risk")
        self.assertLess(risky.score, 60)
        advisor_ids = {item.item_id for item in risky.advisor_items}
        self.assertIn("shields_disabled", advisor_ids)
        self.assertIn("stale_definitions", advisor_ids)
        self.assertIn("pending_threats", advisor_ids)

        # Protection matrix contains all 5 columns for every row
        self.assertGreaterEqual(len(PROTECTION_MATRIX_ROWS), 8)
        for row in PROTECTION_MATRIX_ROWS:
            for col in ("basic", "standard", "advanced", "maximum", "lockdown"):
                self.assertIn(col, row)

    def test_dual_themes_jarvis_and_classic_with_high_contrast(self) -> None:
        self.assertEqual(VALID_THEMES, ("jarvis", "classic"))
        jarvis_qss = build_dual_theme_qss("jarvis", font_scale=1.15)
        classic_qss = build_dual_theme_qss("classic", font_scale=1.0)
        hc_qss = build_dual_theme_qss("jarvis", high_contrast=True)

        self.assertIn(THEME_SPECS["jarvis"].bg_primary, jarvis_qss)
        self.assertIn(THEME_SPECS["classic"].bg_primary, classic_qss)
        self.assertIn("#FFFFFF", hc_qss)


if __name__ == "__main__":
    unittest.main()
