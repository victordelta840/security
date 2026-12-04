"""Unit tests for Task 9: All 11 Defense-in-Depth Hardening Modules & Suite Adapter."""

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from shadowtrace_suite.hardening import (
    CloudHashReputationClient,
    DefenseInDepthSuite,
    FileActivityEvent,
    LayerSignal,
    PersistenceMonitor,
    ProcessInfo,
    SecureUpdater,
    SelfProtectionGuard,
    TamperDetectedError,
    UpdateVerificationError,
    WatchdogMonitor,
    compute_shannon_entropy,
)
from shadowtrace_suite.security.advanced_levels import AdvancedSecurityLevel, PinRequiredError


class TestDefenseInDepthTask9(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.suite = DefenseInDepthSuite(self.root / "hardening_data", update_signing_secret="test-signing-key-123")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_1_multi_layer_verdict_engine(self) -> None:
        # Single high-confidence layer triggers BLOCK even if other layers are 0
        v_high = self.suite.verdict_engine.evaluate(
            [
                LayerSignal("signature", 0.95, indicators=("EICAR signature",)),
                LayerSignal("heuristic", 0.0),
                LayerSignal("deep_learning", 0.05),
                LayerSignal("behavior", 0.0),
                LayerSignal("reputation", 0.0),
            ]
        )
        self.assertEqual(v_high.decision, "BLOCK")
        self.assertIn("single_high_confidence_layer", v_high.trigger_rule)
        self.assertTrue(any("Signature" in line for line in v_high.explanation_lines))

        # Multiple medium layers corroborate to BLOCK
        v_multi = self.suite.verdict_engine.evaluate(
            [
                LayerSignal("signature", 0.0),
                LayerSignal("heuristic", 0.55, indicators=("Suspicious macro",)),
                LayerSignal("deep_learning", 0.52, indicators=("Neural anomaly",)),
                LayerSignal("behavior", 0.10),
            ]
        )
        self.assertEqual(v_multi.decision, "BLOCK")
        self.assertIn("multi_layer_corroboration", v_multi.trigger_rule)

        # Allow-list bypasses cleanly
        v_white = self.suite.verdict_engine.evaluate([LayerSignal("signature", 0.99)], whitelisted=True)
        self.assertEqual(v_white.decision, "ALLOW")

    def test_2_self_protection_manifest_pin_and_watchdog(self) -> None:
        model_file = self.root / "model.bin"
        model_file.write_bytes(b"trusted-model-weights-v1")
        guard = SelfProtectionGuard(self.root / "manifest.json")
        guard.build_manifest([model_file])

        ok_rep = guard.verify_startup_integrity(raise_on_tamper=True)
        self.assertTrue(ok_rep.ok)
        self.assertEqual(ok_rep.verified_count, 1)

        # Tampering with the model causes startup integrity refusal
        model_file.write_bytes(b"TAMPERED-WEIGHTS")
        with self.assertRaises(TamperDetectedError):
            guard.verify_startup_integrity(raise_on_tamper=True)

        # PIN guard in Maximum/Lockdown
        with self.assertRaises(PinRequiredError):
            guard.assert_can_disable_protection(
                active_level=AdvancedSecurityLevel.LOCKDOWN,
                pin_verifier=lambda p: p == "1234",
                supplied_pin="wrong",
            )
        guard.assert_can_disable_protection(
            active_level=AdvancedSecurityLevel.LOCKDOWN,
            pin_verifier=lambda p: p == "1234",
            supplied_pin="1234",
        )

        # Watchdog detects stopped engine and triggers restart callback
        alerts: list[str] = []
        wd = WatchdogMonitor(is_alive_fn=lambda: False, on_restart_required=alerts.append)
        self.assertFalse(wd.check_once())
        self.assertEqual(wd.restart_count, 1)
        self.assertEqual(len(alerts), 1)

    def test_3_anti_ransomware_burst_canary_and_encrypted_rollback(self) -> None:
        suspended_pids: list[int] = []
        guard = self.suite.anti_ransomware
        guard._suspend_cb = lambda pid: (suspended_pids.append(pid), True)[1]

        # Canary decoy touch detection
        docs = self.root / "Docs"
        canary = guard.canaries.deploy_in_folder(docs)
        canary.write_text("encrypted-by-ransomware", encoding="utf-8")
        alert = guard.record_event(
            FileActivityEvent(pid=4242, process_name="bad.exe", path=str(canary), operation="modify")
        )
        self.assertTrue(alert.triggered)
        self.assertTrue(alert.canary_hit)
        self.assertTrue(alert.suspended)
        self.assertEqual(suspended_pids, [4242])

        # Shannon entropy spike + suspicious extension
        low_ent = compute_shannon_entropy(b"A" * 1024)
        high_ent = compute_shannon_entropy(os.urandom(2048))
        self.assertLess(low_ent, 1.0)
        self.assertGreater(high_ent, 7.3)
        ext_alert = guard.record_event(
            FileActivityEvent(
                pid=9999,
                process_name="crypt.exe",
                path=str(docs / "budget.xlsx"),
                new_path=str(docs / "budget.xlsx.locked"),
                operation="rename",
                entropy_before=low_ent,
                entropy_after=high_ent,
            ),
            auto_suspend=False,
        )
        self.assertTrue(ext_alert.triggered)

        # Bounded encrypted rollback snapshot & byte-identical restore
        target = docs / "important.txt"
        original_bytes = b"Critical financial ledger data 2026"
        target.write_bytes(original_bytes)
        snap_id = self.suite.rollback_vault.snapshot_file(target)
        self.assertIsNotNone(snap_id)
        target.write_bytes(b"CORRUPTED_BY_RANSOMWARE")
        self.suite.rollback_vault.restore_snapshot(snap_id or "")
        self.assertEqual(target.read_bytes(), original_bytes)
        self.assertGreaterEqual(self.suite.rollback_vault.cleanup_all(), 1)

    def test_4_script_and_lolbin_monitor(self) -> None:
        res_ps = self.suite.script_monitor.inspect_command(
            "powershell.exe",
            "powershell.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=",
            parent_name="winword.exe",
            level=AdvancedSecurityLevel.MAXIMUM,
        )
        self.assertTrue(res_ps.flagged)
        self.assertEqual(res_ps.action, "block")
        self.assertGreaterEqual(res_ps.risk_score, 0.90)

        res_macro = self.suite.script_monitor.inspect_document_path(
            r"C:\Users\Alice\Downloads\invoice_macro.docm",
            level=AdvancedSecurityLevel.STANDARD,
        )
        self.assertTrue(res_macro.flagged)
        self.assertEqual(res_macro.action, "alert")

    def test_5_persistence_monitor_and_hosts_revert(self) -> None:
        hosts = self.root / "hosts"
        hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")
        startup_dir = self.root / "startup"
        startup_dir.mkdir()

        pm = PersistenceMonitor(
            hosts_path=hosts,
            startup_dirs=[startup_dir],
            backup_dir=self.root / "pm_bak",
        )
        pm.capture_baseline(registry_run_entries={"OneDrive": "onedrive.exe"})

        # Simulate DNS hijack + rogue startup item + new Run key
        hosts.write_text("198.51.100.66 bank.example\n", encoding="utf-8")
        (startup_dir / "updater.bat").write_text("echo persist", encoding="utf-8")
        audit = pm.check_changes(
            registry_run_entries={"OneDrive": "onedrive.exe", "EvilRun": "c:\\temp\\evil.exe"}
        )
        self.assertFalse(audit.clean)
        cats = {c.category for c in audit.changes}
        self.assertEqual(cats, {"hosts_file", "startup_folder", "registry_run"})

        # Safe revert restores hosts file cleanly
        self.assertTrue(pm.revert_hosts_file())
        self.assertEqual(hosts.read_text(encoding="utf-8"), "127.0.0.1 localhost\n")

    def test_6_process_and_memory_scanner(self) -> None:
        findings = self.suite.process_scanner.scan_processes(
            [
                ProcessInfo(
                    pid=1234,
                    name="powershell.exe",
                    exe_path=r"C:\Users\Bob\Downloads\dropper.exe",
                    parent_name="winword.exe",
                    signed=False,
                ),
                ProcessInfo(pid=100, name="systemd", exe_path="/usr/lib/systemd/systemd", signed=True),
            ]
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].pid, 1234)
        self.assertGreaterEqual(findings[0].risk_score, 0.90)

    def test_7_web_phishing_network_and_safe_firewall_argv(self) -> None:
        v_bad = self.suite.web_network_guard.check_url("https://paypa1-security-check.invalid/login")
        self.assertEqual(v_bad.decision, "BLOCK")

        v_dl = self.suite.web_network_guard.check_url("https://example.org/files/invoice.pdf.exe")
        self.assertEqual(v_dl.decision, "BLOCK")

        alert = self.suite.web_network_guard.inspect_outbound_connection(
            process_name="unknown.exe",
            remote_host="198.51.100.66",
            remote_port=443,
        )
        self.assertTrue(alert.blocked)
        self.assertGreater(len(alert.firewall_argv), 0)

        # Injection attempt in firewall target is rejected cleanly
        with self.assertRaises(ValueError):
            self.suite.web_network_guard.build_firewall_block_argv("1.2.3.4; rm -rf /")

    def test_8_opt_in_cloud_hash_reputation_cache_and_rate_limit(self) -> None:
        sha = hashlib.sha256(b"sample").hexdigest()
        # Disabled by default
        disabled_res = self.suite.cloud_reputation.lookup_sha256(sha)
        self.assertEqual(disabled_res.source, "disabled")

        # Enabled with mocked hash-only HTTP client + rate limiter + TTL cache
        calls: list[str] = []
        now = [100.0]

        def _mock_get(url: str, _hdrs: dict[str, str], _timeout: float) -> dict[str, object]:
            calls.append(url)
            return {"data": {"attributes": {"last_analysis_stats": {"malicious": 12, "harmless": 50}}}}

        client = CloudHashReputationClient(
            enabled=True,
            api_key="user-supplied-key",
            max_requests_per_minute=1,
            http_get_fn=_mock_get,
            clock=lambda: now[0],
        )
        r1 = client.lookup_sha256(sha)
        self.assertEqual(r1.source, "cloud_api")
        self.assertEqual(r1.malicious_votes, 12)
        self.assertIn(sha, calls[0])

        # Second identical hash served from cache (zero extra HTTP calls)
        r2 = client.lookup_sha256(sha)
        self.assertEqual(r2.source, "cache")
        self.assertEqual(len(calls), 1)

        # Different hash within same minute hits rate limit cleanly
        sha2 = hashlib.sha256(b"other").hexdigest()
        r3 = client.lookup_sha256(sha2)
        self.assertEqual(r3.source, "rate_limited")

    def test_9_secure_signed_updates_and_rollback_on_failed_selftest(self) -> None:
        secret = "test-signing-key-123"
        # Non-HTTPS URL rejected
        with self.assertRaises(UpdateVerificationError):
            self.suite.secure_updater.fetch_signed_bundle_https("http://insecure.example/update.json")

        # Valid signed bundle applies cleanly
        good_bundle = SecureUpdater.sign_bundle(
            {"version": "2.0.0", "signatures": ["EICAR", "NEW-SIG-2026"]},
            secret,
        )
        rec = self.suite.secure_updater.apply_signed_bundle(good_bundle)
        self.assertEqual(rec.status, "applied")
        self.assertEqual(self.suite.secure_updater.get_active_version(), "2.0.0")

        # Tampered signature rejected
        bad_bundle = dict(good_bundle)
        bad_bundle["signature_hmac_sha256"] = "0" * 64
        with self.assertRaises(UpdateVerificationError):
            self.suite.secure_updater.apply_signed_bundle(bad_bundle)

        # Failed post-apply self-test automatically rolls back to 2.0.0
        flaky_bundle = SecureUpdater.sign_bundle({"version": "3.0.0", "signatures": ["X"]}, secret)
        with self.assertRaises(UpdateVerificationError):
            self.suite.secure_updater.apply_signed_bundle(flaky_bundle, self_test_fn=lambda _p: False)
        self.assertEqual(self.suite.secure_updater.get_active_version(), "2.0.0")

    def test_10_usb_device_control_autorun_and_lockdown_gate(self) -> None:
        usb_mount = self.root / "usb_drive"
        usb_mount.mkdir()
        (usb_mount / "autorun.inf").write_text("[AutoRun]\nopen=setup.exe\n", encoding="utf-8")

        # Advanced blocks autorun.inf
        rep_adv = self.suite.usb_controller.inspect_drive("USB-001", usb_mount, level=AdvancedSecurityLevel.ADVANCED)
        self.assertFalse(rep_adv.allowed)
        self.assertTrue(rep_adv.autorun_detected)

        # Lockdown blocks unknown clean USB until approved
        clean_usb = self.root / "usb_clean"
        clean_usb.mkdir()
        rep_lock = self.suite.usb_controller.inspect_drive("USB-NEW", clean_usb, level=AdvancedSecurityLevel.LOCKDOWN)
        self.assertFalse(rep_lock.allowed)
        self.suite.usb_controller.approve_device("USB-NEW")
        rep_ok = self.suite.usb_controller.inspect_drive("USB-NEW", clean_usb, level=AdvancedSecurityLevel.LOCKDOWN)
        self.assertTrue(rep_ok.allowed)

    def test_11_reporting_false_positives_allowlist_and_safe_test_lab(self) -> None:
        sha = hashlib.sha256(b"trusted-tool").hexdigest()
        self.suite.reporting.add_allowed_signer("CN=ShadowTrace Verified")
        self.assertTrue(self.suite.reporting.is_allowed(signer_cn="CN=ShadowTrace Verified"))

        self.suite.reporting.log_detection(
            file_path="<script>alert(1)</script>.txt",
            sha256=sha,
            decision="WARN",
            risk_score_0_100=62.5,
            action_taken="Notified",
            layers="heuristic",
        )
        events = self.suite.reporting.query_detections(decision="WARN")
        self.assertEqual(len(events), 1)

        # False-positive ticket + optional allow-list addition
        fp = self.suite.reporting.report_false_positive(
            file_name="tool.exe",
            sha256=sha,
            original_decision="WARN",
            user_note="Internal build tool",
            add_to_allowlist=True,
        )
        self.assertTrue(fp.report_id.startswith("fp-"))
        self.assertTrue(self.suite.reporting.is_allowed(sha256=sha))

        # CSV + HTML-escaped report export
        csv_path = self.suite.reporting.export_csv(self.root / "out.csv", events)
        html_path = self.suite.reporting.export_html_report(self.root / "out.html", events)
        self.assertTrue(csv_path.is_file())
        html_text = html_path.read_text(encoding="utf-8")
        self.assertNotIn("<script>alert(1)</script>", html_text)
        self.assertIn("&lt;script&gt;", html_text)

        # Safe local test lab generates harmless fixtures
        lab = self.suite.reporting.create_safe_test_lab(self.root / "test_lab")
        self.assertTrue(lab["eicar"].is_file())
        self.assertTrue(lab["clean"].is_file())
        self.assertTrue(lab["corrupted"].is_file())

    def test_suite_level_switching(self) -> None:
        self.suite.apply_security_level(AdvancedSecurityLevel.BASIC)
        self.assertFalse(self.suite.anti_ransomware.enabled)
        self.suite.apply_security_level(AdvancedSecurityLevel.MAXIMUM)
        self.assertTrue(self.suite.anti_ransomware.enabled)
        self.assertTrue(self.suite.persistence_monitor.enabled)
        self.assertTrue(self.suite.process_scanner.enabled)


if __name__ == "__main__":
    unittest.main()
