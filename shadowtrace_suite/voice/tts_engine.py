"""Serialized, non-overlapping, interruptible TTS engine (pyttsx3==2.90 + Safe Mode fallback).

Guarantees (Rule B, C, F):
- Runs inside a single dedicated background worker thread so GUI never blocks.
- Serializes utterances through a thread-safe queue so TTS NEVER overlaps itself.
- Supports `interrupt()` and `speak(..., interrupt=True)` to cancel queued text
  and immediately stop the active speech utterance.
- Falls back cleanly to a silent no-op/callback backend when `pyttsx3` or an
  OS audio driver is unavailable (never crashes).
"""

from __future__ import annotations

import logging
import queue
import threading
from typing import Callable, Optional, Protocol

logger = logging.getLogger("shadowtrace.voice.tts")


class _TTSDriver(Protocol):
    def say(self, text: str) -> None: ...
    def runAndWait(self) -> None: ...
    def stop(self) -> None: ...


class TTSEngine:
    """Thread-safe non-overlapping text-to-speech worker."""

    def __init__(
        self,
        *,
        rate: int = 185,
        enabled: bool = True,
        driver: Optional[_TTSDriver] = None,
        on_spoken: Optional[Callable[[str], None]] = None,
    ) -> None:
        self._rate = max(100, min(300, int(rate)))
        self._enabled = enabled
        self._injected_driver = driver
        self._on_spoken = on_spoken

        self._queue: queue.Queue[Optional[str]] = queue.Queue(maxsize=32)
        self._stop_event = threading.Event()
        self._speaking_event = threading.Event()
        self._ready_event = threading.Event()
        self._driver_lock = threading.RLock()
        self._active_driver: Optional[_TTSDriver] = None
        self._started = False
        self._worker: Optional[threading.Thread] = None

    @property
    def is_speaking(self) -> bool:
        return self._speaking_event.is_set()

    def start(self) -> None:
        """Start the single serialized TTS worker thread and wait for driver init."""
        with self._driver_lock:
            if self._started:
                return
            self._stop_event.clear()
            self._ready_event.clear()
            self._worker = threading.Thread(
                target=self._run_loop,
                name="ShadowTrace-TTS",
                daemon=True,
            )
            self._started = True
            self._worker.start()
        self._ready_event.wait(timeout=1.0)

    def speak(self, text: str, *, interrupt: bool = False) -> bool:
        """Enqueue text for serialized speech; optionally interrupt active speech first."""
        cleaned = text.strip()
        if not cleaned or not self._enabled or self._stop_event.is_set():
            return False

        if not self._started:
            self.start()

        if interrupt:
            self.interrupt()

        try:
            self._queue.put_nowait(cleaned[:800])
            return True
        except queue.Full:
            logger.warning("TTS queue full; dropping oldest queued message.")
            try:
                self._queue.get_nowait()
                self._queue.task_done()
            except queue.Empty:
                pass
            try:
                self._queue.put_nowait(cleaned[:800])
                return True
            except queue.Full:
                return False

    def interrupt(self) -> None:
        """Clear pending queued utterances and stop any currently playing speech."""
        while True:
            try:
                item = self._queue.get_nowait()
                if item is not None:
                    self._queue.task_done()
            except queue.Empty:
                break

        with self._driver_lock:
            if self._active_driver is not None:
                try:
                    self._active_driver.stop()
                except (RuntimeError, OSError) as exc:
                    logger.debug("TTS driver stop notice: %s", exc)

    def shutdown(self, timeout: float = 2.0) -> None:
        """Interrupt active speech and join the TTS worker thread cleanly."""
        self._stop_event.set()
        self.interrupt()
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        worker = self._worker
        if worker is not None and worker.is_alive():
            worker.join(timeout=timeout)
        with self._driver_lock:
            self._started = False
            self._active_driver = None

    def _init_driver(self) -> Optional[_TTSDriver]:
        if self._injected_driver is not None:
            return self._injected_driver
        try:
            import pyttsx3

            engine = pyttsx3.init()
            engine.setProperty("rate", self._rate)
            return engine
        except (ImportError, RuntimeError, OSError, KeyError) as exc:
            logger.info("TTS hardware/pyttsx3 unavailable (%s); using silent fallback.", exc)
            return None

    def _run_loop(self) -> None:
        driver = self._init_driver()
        with self._driver_lock:
            self._active_driver = driver
        self._ready_event.set()

        while not self._stop_event.is_set():
            try:
                utterance = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue

            if utterance is None:
                self._queue.task_done()
                break

            self._speaking_event.set()
            try:
                if driver is not None:
                    driver.say(utterance)
                    driver.runAndWait()
                if self._on_spoken is not None:
                    self._on_spoken(utterance)
            except (RuntimeError, OSError) as exc:
                logger.warning("TTS playback error handled safely: %s", exc)
            finally:
                self._speaking_event.clear()
                self._queue.task_done()
