"""Unit tests for Phase 4 CommandIntentParser and non-overlapping TTSEngine."""

from __future__ import annotations

import threading
import unittest

from shadowtrace_suite.voice import (
    CommandIntentParser,
    IntentStatus,
    IntentType,
    TTSEngine,
    VoiceController,
    sanitize_voice_text,
)


class _MockTTSDriver:
    """In-memory TTS driver tracking concurrency and stop calls without audio hardware."""

    def __init__(self) -> None:
        self.active = 0
        self.max_active = 0
        self.spoken: list[str] = []
        self.stop_calls = 0
        self._lock = threading.Lock()
        self._cancel = threading.Event()
        self._current = ""

    def say(self, text: str) -> None:
        self._current = text

    def runAndWait(self) -> None:
        with self._lock:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        self._cancel.clear()
        self._cancel.wait(timeout=0.04)
        with self._lock:
            self.spoken.append(self._current)
            self.active -= 1

    def stop(self) -> None:
        self.stop_calls += 1
        self._cancel.set()


class TestIntentParserAndTTS(unittest.TestCase):
    """Covers English/Hinglish intents, Did-you-mean, conflicts, debounce, and TTS serialization."""

    def setUp(self) -> None:
        self.parser = CommandIntentParser(debounce_seconds=2.5)

    def test_wake_word_and_quick_scan(self) -> None:
        res = self.parser.parse("Hey Jarvis, run quick scan", now=10.0)
        self.assertEqual(res.status, IntentStatus.MATCHED)
        self.assertEqual(res.intent, IntentType.QUICK_SCAN)

    def test_hinglish_commands(self) -> None:
        res_status = self.parser.parse("status batao", now=10.0)
        self.assertEqual(res_status.status, IntentStatus.MATCHED)
        self.assertEqual(res_status.intent, IntentType.SHOW_STATUS)

        res_stop = self.parser.parse("chup raho", now=11.0)
        self.assertEqual(res_stop.status, IntentStatus.MATCHED)
        self.assertEqual(res_stop.intent, IntentType.STOP_SPEAKING)

    def test_low_confidence_asks_did_you_mean(self) -> None:
        res = self.parser.parse("quick scan", asr_confidence=0.35, now=20.0)
        self.assertEqual(res.status, IntentStatus.NEEDS_CLARIFICATION)
        self.assertEqual(res.suggested_intent, IntentType.QUICK_SCAN)
        self.assertIn("Did you mean", res.clarification_prompt or "")

    def test_conflicting_commands_rejected(self) -> None:
        for phrase in (
            "start scan and cancel scan",
            "pause scan and resume scan",
            "enable shield and disable shield",
            "quarantine file and restore file",
        ):
            res = self.parser.parse(phrase, now=30.0)
            self.assertEqual(res.status, IntentStatus.CONFLICT, msg=f"Failed for: {phrase}")

    def test_repeated_command_debounced_then_allowed(self) -> None:
        first = self.parser.parse("show status", now=100.0)
        dup = self.parser.parse("show status", now=101.2)
        after = self.parser.parse("show status", now=103.0)
        self.assertEqual(first.status, IntentStatus.MATCHED)
        self.assertEqual(dup.status, IntentStatus.DUPLICATE_IGNORED)
        self.assertEqual(after.status, IntentStatus.MATCHED)

    def test_structured_level_and_shield_extraction(self) -> None:
        lvl = self.parser.parse("set security level to advanced", now=50.0)
        self.assertEqual(lvl.status, IntentStatus.MATCHED)
        self.assertEqual(lvl.intent, IntentType.SET_SECURITY_LEVEL)
        self.assertEqual(lvl.parameters.get("level"), "advanced")

        sh = self.parser.parse("disable lockfile shield", now=55.0)
        self.assertEqual(sh.status, IntentStatus.MATCHED)
        self.assertEqual(sh.intent, IntentType.TOGGLE_SHIELD)
        self.assertEqual(sh.parameters.get("shield_key"), "lockfileIntegrity")
        self.assertEqual(sh.parameters.get("enabled"), "false")

    def test_sanitization_and_destructive_confirmation(self) -> None:
        clean = sanitize_voice_text("scan a.txt; rm -rf / && echo pwned")
        for forbidden in (";", "&", "|", "`", "$"):
            self.assertNotIn(forbidden, clean)

        q = self.parser.parse("quarantine file", now=60.0)
        self.assertEqual(q.status, IntentStatus.MATCHED)
        self.assertTrue(q.requires_confirmation)

    def test_tts_never_overlaps_and_supports_interrupt(self) -> None:
        driver = _MockTTSDriver()
        tts = TTSEngine(driver=driver)
        tts.start()
        try:
            tts.speak("Alert one")
            tts.speak("Alert two")
            tts._queue.join()
            self.assertEqual(driver.max_active, 1)
            self.assertEqual(driver.spoken, ["Alert one", "Alert two"])

            tts.speak("Urgent override", interrupt=True)
            tts._queue.join()
            self.assertGreaterEqual(driver.stop_calls, 1)
        finally:
            tts.shutdown()

    def test_voice_controller_dispatches_and_blocks_conflict(self) -> None:
        received: list[IntentType] = []
        ctrl = VoiceController(
            tts=TTSEngine(driver=_MockTTSDriver()),
            on_intent=lambda p: (received.append(p.intent), "Done.")[1],
        )
        try:
            ok = ctrl.handle_transcript("quick scan", now=200.0)
            bad = ctrl.handle_transcript("start and cancel scan", now=201.0)
            self.assertTrue(ok.dispatched)
            self.assertEqual(received, [IntentType.QUICK_SCAN])
            self.assertFalse(bad.dispatched)
            self.assertEqual(bad.parsed.status, IntentStatus.CONFLICT)
        finally:
            ctrl.shutdown()


if __name__ == "__main__":
    unittest.main()
