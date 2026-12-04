"""Unit tests for Phase 3 headless CLI commands, exit codes (0/1/2), and --json output."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from shadowtrace_suite.adapters.scanner_adapter import EICAR_SIGNATURE
from shadowtrace_suite.cli import EXIT_ERROR, EXIT_OK, EXIT_THREATS_FOUND, run_cli


class TestCLICommands(unittest.TestCase):
    """Covers exact exit codes (0/1/2), clean JSON stdout, quarantine confirm/restore, and safe mode."""

    def _run(self, cfg_path: Path, *args: str) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        code = run_cli(["--config", str(cfg_path), *args], stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def test_scan_clean_eicar_and_blocked_system_path_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            cfg = tdir / "cfg.json"
            cfg.write_text(
                json.dumps({"quarantine": {"quarantine_dir": str(tdir / "vault")}}),
                encoding="utf-8",
            )

            clean = tdir / "ok.js"
            clean.write_text("export const ok = true;\n", encoding="utf-8")
            code, out, _ = self._run(cfg, "scan", str(clean), "--offline", "--json")
            self.assertEqual(code, EXIT_OK)
            data = json.loads(out)
            self.assertEqual(data["threats_found"], 0)

            eicar = tdir / "eicar.txt"
            eicar.write_bytes(EICAR_SIGNATURE)
            code, out, _ = self._run(cfg, "scan", str(eicar), "--offline", "--json")
            self.assertEqual(code, EXIT_THREATS_FOUND)
            data = json.loads(out)
            self.assertEqual(data["threats_found"], 1)

            code, out, _ = self._run(cfg, "scan", "/etc/passwd", "--json")
            self.assertEqual(code, EXIT_ERROR)
            data = json.loads(out)
            self.assertFalse(data["ok"])

    def test_quarantine_confirm_list_restore_and_shield_toggle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            cfg = tdir / "cfg.json"
            cfg.write_text(
                json.dumps({"quarantine": {"quarantine_dir": str(tdir / "vault")}}),
                encoding="utf-8",
            )
            sample = tdir / "flagged.txt"
            sample.write_bytes(EICAR_SIGNATURE)

            # Without --yes must fail with exit code 1
            code, out, _ = self._run(cfg, "quarantine", "add", str(sample), "--json")
            self.assertEqual(code, EXIT_ERROR)
            self.assertEqual(json.loads(out)["code"], "confirmation_required")
            self.assertTrue(sample.exists())

            # With --yes succeeds
            code, out, _ = self._run(
                cfg, "quarantine", "add", str(sample), "--reason", "EICAR", "--yes", "--json"
            )
            self.assertEqual(code, EXIT_OK)
            qid = json.loads(out)["entry"]["quarantine_id"]
            self.assertFalse(sample.exists())

            code, out, _ = self._run(cfg, "quarantine", "list", "--json")
            self.assertEqual(code, EXIT_OK)
            self.assertEqual(json.loads(out)["count"], 1)

            code, out, _ = self._run(cfg, "quarantine", "restore", qid, "--json")
            self.assertEqual(code, EXIT_OK)
            self.assertTrue(sample.exists())
            self.assertEqual(sample.read_bytes(), EICAR_SIGNATURE)

            # Shield toggle
            code, out, _ = self._run(cfg, "shield", "typosquatShield", "--off", "--json")
            self.assertEqual(code, EXIT_OK)
            self.assertFalse(json.loads(out)["shields"]["typosquatShield"])

    def test_safe_mode_chat_and_headless_subprocess(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            cfg = tdir / "cfg.json"
            code, out, _ = self._run(cfg, "chat", "Check status", "--safe-mode", "--json")
            self.assertEqual(code, EXIT_OK)
            data = json.loads(out)
            self.assertTrue(data["used_safe_mode"])

            proc = subprocess.run(
                [sys.executable, "-m", "shadowtrace_suite.cli", "--config", str(cfg), "status", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertIn(proc.returncode, (EXIT_OK, EXIT_THREATS_FOUND))
            parsed = json.loads(proc.stdout)
            self.assertTrue(parsed["ok"])


if __name__ == "__main__":
    unittest.main()
