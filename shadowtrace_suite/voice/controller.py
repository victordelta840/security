"""Thread-safe VoiceController combining STT, IntentParser, and interruptible TTS.

Cleanly bridges Phase 4 into both Phase 2 (GUI) and Phase 3 (CLI) without
modifying any existing ShadowTrace engine files.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Callable, Optional

from .intent_parser import CommandIntentParser, IntentStatus, IntentType, ParsedIntent
from .recognizer import VoiceEvent, VoiceEventType, VoiceRecognizerEngine
from .tts_engine import TTSEngine

logger = logging.getLogger("shadowtrace.voice.controller")


@dataclass(slots=True)
class VoiceDispatchResult:
    """Result of handling a voice utterance through parser + TTS."""

    parsed: ParsedIntent
    spoken_response: str
    dispatched: bool


class VoiceController:
    """High-level facade orchestrating speech input, intent parsing, and TTS output."""

    def __init__(
        self,
        *,
        parser: Optional[CommandIntentParser] = None,
        tts: Optional[TTSEngine] = None,
        recognizer: Optional[VoiceRecognizerEngine] = None,
        on_intent: Optional[Callable[[ParsedIntent], Optional[str]]] = None,
        speak_responses: bool = True,
    ) -> None:
        self.parser = parser or CommandIntentParser()
        self.tts = tts or TTSEngine(enabled=speak_responses)
        self.recognizer = recognizer or VoiceRecognizerEngine(on_event=self._on_voice_event)
        self._on_intent = on_intent
        self._speak_responses = speak_responses

    def start_listening(self, *, continuous: bool = False) -> bool:
        """Interrupt active speech and begin non-blocking microphone capture."""
        self.tts.interrupt()
        return self.recognizer.start_listening(continuous=continuous)

    def stop_listening(self) -> None:
        """Stop microphone capture cleanly."""
        self.recognizer.stop_listening()

    def interrupt_speech(self) -> None:
        """Immediately stop any active or queued TTS utterance."""
        self.tts.interrupt()

    def handle_transcript(
        self,
        text: str,
        *,
        asr_confidence: float = 1.0,
        now: Optional[float] = None,
    ) -> VoiceDispatchResult:
        """Parse recognized text, handle edge cases, invoke callback, and speak feedback."""
        parsed = self.parser.parse(text, asr_confidence=asr_confidence, now=now)

        if parsed.intent == IntentType.STOP_SPEAKING and parsed.status == IntentStatus.MATCHED:
            self.tts.interrupt()
            return VoiceDispatchResult(parsed=parsed, spoken_response="", dispatched=True)

        if parsed.status == IntentStatus.DUPLICATE_IGNORED:
            logger.info("Debounced duplicate voice command: %s", parsed.sanitized_text)
            return VoiceDispatchResult(parsed=parsed, spoken_response="", dispatched=False)

        if parsed.status in (IntentStatus.CONFLICT, IntentStatus.NEEDS_CLARIFICATION, IntentStatus.UNKNOWN):
            reply = parsed.clarification_prompt or "Please repeat that command clearly."
            self._say(reply)
            return VoiceDispatchResult(parsed=parsed, spoken_response=reply, dispatched=False)

        if parsed.status == IntentStatus.EMPTY:
            return VoiceDispatchResult(parsed=parsed, spoken_response="", dispatched=False)

        if parsed.requires_confirmation:
            reply = (
                f"Confirmation required before executing {parsed.intent.value.replace('_', ' ')}. "
                "Please confirm in the console."
            )
            self._say(reply)
            if self._on_intent is not None:
                self._on_intent(parsed)
            return VoiceDispatchResult(parsed=parsed, spoken_response=reply, dispatched=True)

        spoken = ""
        if self._on_intent is not None:
            custom_reply = self._on_intent(parsed)
            if isinstance(custom_reply, str) and custom_reply.strip():
                spoken = custom_reply.strip()

        if not spoken:
            spoken = f"Running {parsed.intent.value.replace('_', ' ')}."
        self._say(spoken)
        return VoiceDispatchResult(parsed=parsed, spoken_response=spoken, dispatched=True)

    def shutdown(self) -> None:
        """Stop recognizer and TTS worker threads cleanly."""
        self.recognizer.stop_listening()
        self.tts.shutdown()

    def _say(self, message: str) -> None:
        if self._speak_responses and message.strip():
            self.tts.speak(message, interrupt=False)

    def _on_voice_event(self, event: VoiceEvent) -> None:
        if event.event_type == VoiceEventType.TRANSCRIPT:
            self.handle_transcript(event.text, asr_confidence=event.confidence)
        elif event.event_type in (
            VoiceEventType.UNCLEAR_SPEECH,
            VoiceEventType.SILENCE_TIMEOUT,
            VoiceEventType.OFFLINE_ERROR,
            VoiceEventType.MICROPHONE_UNAVAILABLE,
        ):
            logger.info("Voice event (%s): %s", event.event_type.value, event.message)
            if event.message:
                self._say(event.message)
