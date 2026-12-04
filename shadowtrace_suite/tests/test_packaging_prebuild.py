"""Unit tests for Step 10A: Pre-Build Packaging Paths, ONNX CPU Adapter, & --self-test."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from shadowtrace_suite.cli import EXIT_OK, run_cli
from shadowtrace_suite.dl.features import FEATURE_DIM
from shadowtrace_suite.dl.onnx_runtime import OnnxDLInference
from shadowtrace_suite.packaging import (
    collect_prebuild_inventory,
    get_default_config_path,
    get_default_log_file,
    get_default_quarantine_dir,
    resource_path,
)
from shadowtrace_suite.packaging.self_test import run_self_test


class TestStep10APreBuildCheck(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_resource_path_normal_and_pyinstaller_meipass_mode(self) -> None:
        # Normal dev mode finds bundled SVG icons cleanly
        icons_dir = resource_path("shadowtrace_suite/assets/icons")
        self.assertTrue(icons_dir.is_dir())
        self.assertTrue((icons_dir / "shield_standard.svg").is_file())

        # Simulated PyInstaller frozen mode with sys._MEIPASS
        fake_meipass = self.root / "meipass_bundle"
        fake_icons = fake_meipass / "shadowtrace_suite" / "assets" / "icons"
        fake_icons.mkdir(parents=True)
        (fake_icons / "shield_standard.svg").write_text("<svg></svg>", encoding="utf-8")

        with mock.patch.object(sys, "_MEIPASS", str(fake_meipass), create=True):
            resolved = resource_path("shadowtrace_suite/assets/icons/shield_standard.svg")
            self.assertEqual(resolved, fake_icons / "shield_standard.svg")

    def test_writable_paths_route_outside_install_dir(self) -> None:
        env_patch = {
            "SHADOWTRACE_DATA_DIR": str(self.root / "appdata_roaming"),
            "SHADOWTRACE_PROGRAM_DATA_DIR": str(self.root / "programdata"),
        }
        with mock.patch.dict(os.environ, env_patch, clear=False):
            cfg = get_default_config_path()
            log = get_default_log_file()
            quar = get_default_quarantine_dir()
            self.assertTrue(str(cfg).startswith(str((self.root / "appdata_roaming").resolve())))
            self.assertTrue(str(log).startswith(str((self.root / "appdata_roaming").resolve())))
            self.assertTrue(str(quar).startswith(str((self.root / "programdata").resolve())))

    def test_onnx_cpu_adapter_falls_back_safely_without_model_file(self) -> None:
        dl = OnnxDLInference(onnx_model_path=self.root / "nonexistent.onnx")
        self.assertFalse(dl.is_onnx_loaded)
        res = dl.predict_features([0.2] * FEATURE_DIM)
        self.assertTrue(res.used_fallback)
        self.assertGreaterEqual(res.probability, 0.0)
        self.assertLessEqual(res.probability, 1.0)

    def test_self_test_flag_and_inventory(self) -> None:
        env_patch = {
            "SHADOWTRACE_DATA_DIR": str(self.root / "user_data"),
            "SHADOWTRACE_PROGRAM_DATA_DIR": str(self.root / "prog_data"),
        }
        with mock.patch.dict(os.environ, env_patch, clear=False):
            report = run_self_test()
            self.assertTrue(report.ok)
            names = {c.name for c in report.checks}
            self.assertEqual(
                names,
                {"imports", "model", "config", "microphone", "quarantine_writable", "icons"},
            )
            inv = collect_prebuild_inventory()
            self.assertGreaterEqual(inv["bundled_data_files"]["svg_icon_count"], 30)

            out = io.StringIO()
            err = io.StringIO()
            rc = run_cli(["--self-test", "--json"], stdout=out, stderr=err)
            self.assertEqual(rc, EXIT_OK)
            data = json.loads(out.getvalue())
            self.assertTrue(data["ok"])
            self.assertEqual(len(data["checks"]), 6)


if __name__ == "__main__":
    unittest.main()
