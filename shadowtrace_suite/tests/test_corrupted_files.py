"""Unit tests for corrupted/truncated file detection, Unicode paths, and scan cancellation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from shadowtrace_suite.adapters import ScanControl, ScannerAdapter, ShadowTraceHttpClient
from shadowtrace_suite.config.schema import NetworkConfig, ScannerConfig
from shadowtrace_suite.core import PathGuard, ScanAbortedError
from shadowtrace_suite.tests.generate_safe_fixtures import create_safe_fixtures


class TestCorruptedFileDetectionAndStreaming(unittest.TestCase):
    """Covers truncated ZIP/PDF/PNG/JSON, EICAR, Unicode filenames, size limits, and cancel."""

    def _make_scanner(self, *, max_mb: int = 50, chunk_bytes: int = 16) -> ScannerAdapter:
        http = ShadowTraceHttpClient(NetworkConfig(api_base_url="http://127.0.0.1:9"))
        guard = PathGuard(app_root=Path.cwd())
        return ScannerAdapter(
            http,
            ScannerConfig(chunk_size_bytes=chunk_bytes, max_file_size_mb=max_mb),
            guard,
            safe_mode=True,
        )

    def test_safe_fixtures_corrupted_and_eicar_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixtures = create_safe_fixtures(tmp)
            # Small chunk size (16 bytes) specifically verifies rolling EICAR detection across chunk boundaries!
            scanner = self._make_scanner(chunk_bytes=16)

            v_clean = scanner.scan_file(fixtures["clean_sample.js"], use_backend=False)
            self.assertEqual(v_clean.decision, "ALLOW")
            self.assertFalse(v_clean.corrupted)

            v_unicode = scanner.scan_file(fixtures["सुरक्षित_फ़ाइल_테스트.txt"], use_backend=False)
            self.assertEqual(v_unicode.decision, "ALLOW")
            self.assertTrue(len(v_unicode.sha256) == 64)

            v_eicar = scanner.scan_file(fixtures["eicar_safe_test.txt"], use_backend=False)
            self.assertEqual(v_eicar.decision, "BLOCK")
            self.assertEqual(v_eicar.risk_score, 1.0)

            for fname in (
                "truncated_archive.zip",
                "truncated_document.pdf",
                "truncated_image.png",
                "malformed_config.json",
            ):
                verdict = scanner.scan_file(fixtures[fname], use_backend=False)
                self.assertTrue(verdict.corrupted, msg=f"Expected corrupted=True for {fname}")
                self.assertEqual(verdict.decision, "WARN", msg=f"Expected WARN for {fname}")

    def test_scan_cancellation_exits_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixtures = create_safe_fixtures(tmp)
            scanner = self._make_scanner()
            ctrl = ScanControl()
            ctrl.cancel()
            with self.assertRaises(ScanAbortedError):
                scanner.scan_file(fixtures["clean_sample.js"], control=ctrl, use_backend=False)

    def test_oversized_file_skipped_without_loading_into_ram(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp) / "oversized.bin"
            # 2 MiB file vs max_file_size_mb=1 limit
            big.write_bytes(b"\x41" * (2 * 1024 * 1024))
            scanner = self._make_scanner(max_mb=1)
            verdict = scanner.scan_file(big, use_backend=False)
            self.assertEqual(verdict.decision, "SKIPPED")
            self.assertIn("max_file_size_mb", verdict.reasons[0])


if __name__ == "__main__":
    unittest.main()
