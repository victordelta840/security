"""Hybrid Voice Pipeline: STT -> Fast-Path Intent Parser / Claude LLM -> Streamed Sentence TTS."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Callable, Optional

from ..llm_assistant import AssistantReply, PendingToolAction, ShadowLLMAssistant
from .intent_parser import CommandIntentParser, IntentStatus, IntentType, ParsedIntent
from .tts_engine import TTSEngine

logger = logging.getLogger("shadowtrace.voice.llm_bridge")

_FAST_PATH_INTENTS = frozenset(
    {
        IntentType.QUICK_SCAN,
        IntentType.PAUSE_SCAN,
        IntentType.RESUME_SCAN,
        IntentType.CANCEL_SCAN,
        IntentType.SHOW_STATUS,
        IntentType.SET_SECURITY_LEVEL,
        IntentType.GET_SECURITY_LEVEL,
        IntentType.TOGGLE_SHIELD,
        IntentType.STOP_SPEAKING,
    }
)


@dataclass(slots=True)
class HybridVoiceOutcome:
    """Result from either fast-path rule parser or Shadow LLM with streamed TTS."""

    route: str  # "fast_path" | "llm_online" | "llm_offline" | "clarification"
    spoken_text: str
    parsed_intent: Optional[ParsedIntent] = None
    assistant_reply: Optional[AssistantReply] = None
    pending_actions: list[PendingToolAction] | None = None


class ShadowVoiceAssistantBridge:
    """Combines fast rule-based voice commands with ShadowLLMAssistant and sentence TTS."""

    def __init__(
        self,
        *,
        parser: CommandIntentParser,
        llm: ShadowLLMAssistant,
        tts: TTSEngine,
        on_fast_intent: Optional[Callable[[ParsedIntent], str]] = None,
    ) -> None:
        self._parser = parser
        self._llm = llm
        self._tts = tts
        self._on_fast_intent = on_fast_intent

    def process_utterance(
        self,
        transcript: str,
        *,
        asr_confidence: float = 1.0,
        file_metadata: Optional[dict[str, object]] = None,
    ) -> HybridVoiceOutcome:
        """Route simple commands to fast path and complex questions to Shadow LLM -> sentence TTS."""
        parsed = self._parser.parse(transcript, asr_confidence=asr_confidence)

        if parsed.intent == IntentType.STOP_SPEAKING and parsed.status == IntentStatus.MATCHED:
            self._tts.interrupt()
            self._llm.cancel_active_request()
            return HybridVoiceOutcome(route="fast_path", spoken_text="", parsed_intent=parsed)

        if parsed.status in (IntentStatus.CONFLICT, IntentStatus.NEEDS_CLARIFICATION):
            prompt = parsed.clarification_prompt or "Could you please repeat that command?"
            self._tts.speak(prompt, interrupt=False)
            return HybridVoiceOutcome(route="clarification", spoken_text=prompt, parsed_intent=parsed)

        if parsed.status == IntentStatus.DUPLICATE_IGNORED:
            return HybridVoiceOutcome(route="fast_path", spoken_text="", parsed_intent=parsed)

        # Fast path for simple direct commands (zero API latency / zero token cost!)
        if parsed.status == IntentStatus.MATCHED and parsed.intent in _FAST_PATH_INTENTS:
            reply = (
                self._on_fast_intent(parsed)
                if self._on_fast_intent is not None
                else f"Executing {parsed.intent.value.replace('_', ' ')}."
            )
            if reply:
                self._tts.speak(reply, interrupt=False)
            return HybridVoiceOutcome(route="fast_path", spoken_text=reply, parsed_intent=parsed)

        # Complex questions or conversational security queries -> Shadow LLM -> sentence-by-sentence TTS
        def _speak_sentence(sentence: str) -> None:
            self._tts.speak(sentence, interrupt=False)

        llm_reply = self._llm.ask(
            parsed.sanitized_text or transcript,
            file_metadata=file_metadata,
            on_sentence=_speak_sentence,
        )
        route = "llm_online" if llm_reply.mode in ("online_claude", "cached") else "llm_offline"
        return HybridVoiceOutcome(
            route=route,
            spoken_text=llm_reply.text,
            parsed_intent=parsed,
            assistant_reply=llm_reply,
            pending_actions=llm_reply.pending_actions,
        )
