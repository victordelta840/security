"""Unit tests for Phase 5 SecurityLevelManager and Basic/Balanced/Advanced switching."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from shadowtrace_suite.config import ConfigManager, SecurityLevel, ShadowTraceConfig
from shadowtrace_suite.security import SecurityLevelManager, compute_composite_risk_score


class TestSecurityLevels(unittest.TestCase):
    """Verifies profile switching, config persistence, and false-positive auto-quarantine guards."""

    def test_switch_basic_balanced_advanced_and_persist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "levels.json"
            mgr_cfg = ConfigManager(cfg_path)
            cfg = mgr_cfg.load().config
            sec = SecurityLevelManager(cfg, mgr_cfg, protection_adapter=None)

            self.assertEqual(sec.current_level, SecurityLevel.BALANCED)

            r_basic = sec.set_level("basic", sync_backend=False)
            self.assertEqual(r_basic.active_level, SecurityLevel.BASIC)
            self.assertTrue(r_basic.persisted)
            self.assertFalse(cfg.protection.typosquat_shield)
            self.assertTrue(cfg.protection.require_quarantine_confirmation)

            r_adv = sec.set_level(SecurityLevel.ADVANCED, sync_backend=False)
            self.assertEqual(r_adv.active_level, SecurityLevel.ADVANCED)
            self.assertTrue(cfg.protection.workflow_firewall)
            self.assertEqual(cfg.protection.auto_quarantine_min_confidence, 0.95)
            self.assertFalse(cfg.protection.require_quarantine_confirmation)

            # Confirm persistence on fresh ConfigManager reload
            reloaded = ConfigManager(cfg_path).load().config
            self.assertEqual(reloaded.protection.security_level, SecurityLevel.ADVANCED)

    def test_invalid_security_level_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr_cfg = ConfigManager(Path(tmp) / "cfg.json")
            sec = SecurityLevelManager(ShadowTraceConfig(), mgr_cfg)
            with self.assertRaises(ValueError):
                sec.set_level("paranoid-9000", sync_backend=False)

    def test_auto_quarantine_false_positive_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr_cfg = ConfigManager(Path(tmp) / "cfg.json")
            cfg = ShadowTraceConfig()
            sec = SecurityLevelManager(cfg, mgr_cfg)

            # Balanced never auto-quarantines
            high_bal = compute_composite_risk_score(0.99, dl_score=0.99, profile=SecurityLevel.BALANCED)
            self.assertFalse(sec.should_auto_quarantine(high_bal))

            # Switch to Advanced
            sec.set_level(SecurityLevel.ADVANCED, sync_backend=False)
            mid_adv = compute_composite_risk_score(0.84, dl_score=0.84, profile=SecurityLevel.ADVANCED)
            self.assertFalse(sec.should_auto_quarantine(mid_adv))

            hi_adv = compute_composite_risk_score(0.97, dl_score=0.98, profile=SecurityLevel.ADVANCED)
            self.assertTrue(sec.should_auto_quarantine(hi_adv, is_whitelisted=False, is_system_path=False))
            self.assertFalse(sec.should_auto_quarantine(hi_adv, is_whitelisted=True, is_system_path=False))
            self.assertFalse(sec.should_auto_quarantine(hi_adv, is_whitelisted=False, is_system_path=True))


if __name__ == "__main__":
    unittest.main()
