"""Non-blocking background speech recognition engine (SpeechRecognition==3.10.4).

Handles every required voice edge case cleanly without ever crashing (Rule C & F):
- Missing SpeechRecognition or PyAudio library (`ImportError`)
- Missing/disconnected microphone (`OSError`, `AttributeError`)
- Background noise ambient calibration (`adjust_for_ambient_noise`)
- Silence timeout (`WaitTimeoutError`)
- Unclear/unintelligible speech (`UnknownValueError`)
- Offline / no internet (`RequestError`)
"""

from __future__ import annotations

import logging
import queue
import threading
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional

logger = logging.getLogger("shadowtrace.voice.recognizer")


class VoiceEventType(str, Enum):
    """Events emitted by VoiceRecognizerEngine onto a thread-safe queue/callback."""

    READY = "ready"
    TRANSCRIPT = "transcript"
    SILENCE_TIMEOUT = "silence_timeout"
    UNCLEAR_SPEECH = "unclear_speech"
    OFFLINE_ERROR = "offline_error"
    MICROPHONE_UNAVAILABLE = "microphone_unavailable"
    STOPPED = "stopped"


@dataclass(slots=True)
class VoiceEvent:
    """Single recognition outcome emitted from the background voice thread."""

    event_type: VoiceEventType
    text: str = ""
    confidence: float = 0.0
    message: str = ""


class VoiceRecognizerEngine:
    """Background microphone listener using SpeechRecognition==3.10.4 with safe fallbacks."""

    def __init__(
        self,
        *,
        language: str = "en-IN",
        silence_timeout_sec: float = 5.0,
        phrase_time_limit_sec: float = 8.0,
        ambient_calibration_sec: float = 0.6,
        on_event: Optional[Callable[[VoiceEvent], None]] = None,
    ) -> None:
        self._language = language
        self._silence_timeout = max(1.0, float(silence_timeout_sec))
        self._phrase_limit = max(2.0, float(phrase_time_limit_sec))
        self._ambient_sec = max(0.2, min(3.0, float(ambient_calibration_sec)))
        self._on_event = on_event

        self.events: queue.Queue[VoiceEvent] = queue.Queue(maxsize=64)
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None

    @property
    def is_listening(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def _emit(self, event: VoiceEvent) -> None:
        try:
            self.events.put_nowait(event)
        except queue.Full:
            try:
                self.events.get_nowait()
            except queue.Empty:
                pass
            try:
                self.events.put_nowait(event)
            except queue.Full:
                pass
        if self._on_event is not None:
            try:
                self._on_event(event)
            except RuntimeError as exc:
                logger.warning("Voice event callback error: %s", exc)

    def start_listening(self, *, continuous: bool = False) -> bool:
        """Start listening in a background thread without blocking GUI/CLI."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return True
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._listen_worker,
                args=(continuous,),
                name="ShadowTrace-STT",
                daemon=True,
            )
            self._thread.start()
            return True

    def stop_listening(self, timeout: float = 2.0) -> None:
        """Signal the background recognizer thread to exit cleanly."""
        self._stop_event.set()
        with self._lock:
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)

    def _listen_worker(self, continuous: bool) -> None:
        try:
            import speech_recognition as sr
        except ImportError as exc:
            logger.warning("SpeechRecognition unavailable: %s", exc)
            self._emit(
                VoiceEvent(
                    event_type=VoiceEventType.MICROPHONE_UNAVAILABLE,
                    message=(
                        "Voice input requires SpeechRecognition==3.10.4 and PyAudio. "
                        "You can continue using text commands safely."
                    ),
                )
            )
            return

        recognizer = sr.Recognizer()
        recognizer.dynamic_energy_threshold = True

        try:
            mic = sr.Microphone()
        except (OSError, AttributeError) as exc:
            logger.warning("Microphone not detected or PyAudio missing: %s", exc)
            self._emit(
                VoiceEvent(
                    event_type=VoiceEventType.MICROPHONE_UNAVAILABLE,
                    message="No working microphone was detected. Switching to text-only mode.",
                )
            )
            return

        try:
            with mic as source:
                recognizer.adjust_for_ambient_noise(source, duration=self._ambient_sec)
                self._emit(
                    VoiceEvent(
                        event_type=VoiceEventType.READY,
                        message="Listening... speak a ShadowTrace command.",
                    )
                )

                while not self._stop_event.is_set():
                    try:
                        audio = recognizer.listen(
                            source,
                            timeout=self._silence_timeout,
                            phrase_time_limit=self._phrase_limit,
                        )
                    except sr.WaitTimeoutError:
                        self._emit(
                            VoiceEvent(
                                event_type=VoiceEventType.SILENCE_TIMEOUT,
                                message="No speech detected before silence timeout.",
                            )
                        )
                        if not continuous:
                            break
                        continue

                    if self._stop_event.is_set():
                        break

                    self._recognize_audio(sr, recognizer, audio)
                    if not continuous:
                        break
        except (OSError, AttributeError) as exc:
            logger.warning("Audio device error while listening: %s", exc)
            self._emit(
                VoiceEvent(
                    event_type=VoiceEventType.MICROPHONE_UNAVAILABLE,
                    message="Microphone stream was interrupted safely.",
                )
            )
        finally:
            self._emit(VoiceEvent(event_type=VoiceEventType.STOPPED, message="Voice listener stopped."))

    def _recognize_audio(self, sr_mod: object, recognizer: object, audio: object) -> None:
        """Transcribe audio using Google Web Speech API with confidence extraction."""
        try:
            # show_all=True returns alternative dicts with real confidence scores when available.
            raw_result = recognizer.recognize_google(  # type: ignore[attr-defined]
                audio,
                language=self._language,
                show_all=True,
            )
            transcript = ""
            confidence = 0.85
            if isinstance(raw_result, dict):
                alts = raw_result.get("alternative", [])
                if isinstance(alts, list) and alts:
                    top = alts[0]
                    if isinstance(top, dict):
                        transcript = str(top.get("transcript", "")).strip()
                        if "confidence" in top:
                            confidence = float(top["confidence"])
            elif isinstance(raw_result, str):
                transcript = raw_result.strip()

            if not transcript:
                self._emit(
                    VoiceEvent(
                        event_type=VoiceEventType.UNCLEAR_SPEECH,
                        message="Speech was unclear due to background noise. Please repeat.",
                    )
                )
                return

            self._emit(
                VoiceEvent(
                    event_type=VoiceEventType.TRANSCRIPT,
                    text=transcript,
                    confidence=round(max(0.0, min(1.0, confidence)), 4),
                    message="Speech recognized.",
                )
            )
        except sr_mod.UnknownValueError:  # type: ignore[attr-defined]
            self._emit(
                VoiceEvent(
                    event_type=VoiceEventType.UNCLEAR_SPEECH,
                    message="Could not understand speech clearly. Please speak again.",
                )
            )
        except sr_mod.RequestError as exc:  # type: ignore[attr-defined]
            logger.warning("Speech recognition network/service error: %s", exc)
            self._emit(
                VoiceEvent(
                    event_type=VoiceEventType.OFFLINE_ERROR,
                    message="Speech recognition requires internet access; offline text commands remain active.",
                )
            )
        except (ValueError, TypeError, OSError) as exc:
            logger.warning("Unexpected STT decoding error: %s", exc)
            self._emit(
                VoiceEvent(
                    event_type=VoiceEventType.UNCLEAR_SPEECH,
                    message="Could not decode speech safely. Please try again.",
                )
            )
