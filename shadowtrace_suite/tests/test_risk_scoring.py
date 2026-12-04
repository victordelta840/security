"""Unit tests for Phase 5 risk-score function (`compute_composite_risk_score`)."""

from __future__ import annotations

import math
import unittest

from shadowtrace_suite.config import SecurityLevel
from shadowtrace_suite.security import RiskBand, compute_composite_risk_score


class TestRiskScoring(unittest.TestCase):
    """Covers risk fusion, whitelist safety, corrupted floor, bounds, and NaN rejection."""

    def test_whitelist_always_allows_and_zeros_score(self) -> None:
        res = compute_composite_risk_score(
            0.99,
            dl_score=0.99,
            hard_ioc_detected=True,
            whitelisted=True,
            profile=SecurityLevel.ADVANCED,
        )
        self.assertEqual(res.action, "ALLOW")
        self.assertEqual(res.final_score, 0.0)
        self.assertEqual(res.band, RiskBand.LOW)
        self.assertFalse(res.eligible_for_auto_quarantine)

    def test_basic_ignores_dl_and_uses_heuristic_only(self) -> None:
        res = compute_composite_risk_score(0.25, dl_score=0.95, profile=SecurityLevel.BASIC)
        self.assertFalse(res.used_deep_learning)
        self.assertEqual(res.action, "ALLOW")
        self.assertAlmostEqual(res.final_score, 0.25, places=4)

    def test_balanced_fuses_heuristic_and_dl_scores(self) -> None:
        res = compute_composite_risk_score(0.80, dl_score=0.90, profile=SecurityLevel.BALANCED)
        self.assertTrue(res.used_deep_learning)
        self.assertAlmostEqual(res.final_score, 0.845, places=4)
        self.assertEqual(res.action, "BLOCK")
        self.assertFalse(res.eligible_for_auto_quarantine)

    def test_corrupted_file_triggers_warn_without_auto_quarantine(self) -> None:
        res = compute_composite_risk_score(
            0.05,
            corrupted_structure=True,
            profile=SecurityLevel.ADVANCED,
        )
        self.assertGreaterEqual(res.final_score, 0.52)
        self.assertIn(res.action, ("WARN", "BLOCK"))
        self.assertFalse(res.eligible_for_auto_quarantine)

    def test_hard_ioc_triggers_critical_block(self) -> None:
        res = compute_composite_risk_score(
            0.10,
            hard_ioc_detected=True,
            profile=SecurityLevel.ADVANCED,
        )
        self.assertGreaterEqual(res.final_score, 0.98)
        self.assertEqual(res.band, RiskBand.CRITICAL)
        self.assertEqual(res.action, "BLOCK")
        self.assertTrue(res.eligible_for_auto_quarantine)

    def test_nan_and_inf_rejected(self) -> None:
        with self.assertRaises(ValueError):
            compute_composite_risk_score(math.nan)
        with self.assertRaises(ValueError):
            compute_composite_risk_score(0.5, dl_score=math.inf)


if __name__ == "__main__":
    unittest.main()
