"""Thin ChatbotAdapter bridging ShadowTrace's POST /v1/ai/chat SSE endpoint."""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from typing import Callable, Optional

from ..core.exceptions import AdapterConnectionError
from .base import ShadowTraceHttpClient

logger = logging.getLogger("shadowtrace.adapters.chatbot")


@dataclass(slots=True)
class ChatMessage:
    """Single chat turn matching ShadowTrace's POST /v1/ai/chat message contract."""

    role: str  # "user" | "model"
    text: str


@dataclass(slots=True)
class ChatResponse:
    """Completed or canceled response from ChatbotAdapter."""

    text: str
    used_safe_mode: bool = False
    canceled: bool = False
    error: Optional[str] = None


class ChatbotAdapter:
    """Streams AI security advisor responses without blocking the caller thread.

    Never hardcodes API keys; all Gemini API calls remain server-side inside
    the untouched ShadowTrace Express server (`POST /v1/ai/chat`).
    """

    def __init__(self, http_client: ShadowTraceHttpClient, *, safe_mode: bool = False) -> None:
        self._http = http_client
        self._safe_mode = safe_mode
        self._lock = threading.Lock()
        self._active_cancel: Optional[threading.Event] = None

    def cancel_active_stream(self) -> None:
        """Interrupt any in-flight AI chat stream cleanly."""
        with self._lock:
            if self._active_cancel is not None:
                self._active_cancel.set()

    def ask_stream(
        self,
        messages: list[ChatMessage],
        *,
        on_delta: Optional[Callable[[str], None]] = None,
        active_view: str = "desktop-console",
        selected_scan_id: Optional[str] = None,
        shields: Optional[dict[str, bool]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> ChatResponse:
        """Send conversation history to POST /v1/ai/chat and stream deltas safely."""
        cleaned = [
            {"role": m.role, "text": m.text.strip()[:4000]}
            for m in messages
            if m.role in ("user", "model") and m.text.strip()
        ]
        if not cleaned or cleaned[-1]["role"] != "user":
            return ChatResponse(
                text="",
                used_safe_mode=True,
                error="Please enter a non-empty security question.",
            )

        if self._safe_mode:
            fallback = (
                "Safe Mode is active: AI Advisor streaming is disabled. "
                "You can still run local static file scans, verify audit records, "
                "and manage quarantined files."
            )
            if on_delta is not None:
                on_delta(fallback)
            return ChatResponse(text=fallback, used_safe_mode=True)

        cancel = cancel_event or threading.Event()
        with self._lock:
            self._active_cancel = cancel

        chunks: list[str] = []
        stream_error: Optional[str] = None

        def _handle_event(event: dict[str, object]) -> None:
            nonlocal stream_error
            if isinstance(event.get("error"), str):
                stream_error = str(event["error"])
                return
            delta = event.get("delta")
            if isinstance(delta, str) and delta:
                chunks.append(delta)
                if on_delta is not None:
                    on_delta(delta)

        try:
            self._http.stream_sse_post(
                "/v1/ai/chat",
                payload={
                    "messages": cleaned[-16:],
                    "activeView": active_view,
                    "selectedScanId": selected_scan_id,
                    "shields": shields or {},
                },
                on_event=_handle_event,
                cancel_event=cancel,
            )
        except AdapterConnectionError as exc:
            logger.warning("ChatbotAdapter backend unavailable: %s", exc.user_message)
            return ChatResponse(
                text="".join(chunks),
                used_safe_mode=True,
                canceled=cancel.is_set(),
                error=exc.user_message,
            )
        finally:
            with self._lock:
                if self._active_cancel is cancel:
                    self._active_cancel = None

        return ChatResponse(
            text="".join(chunks),
            used_safe_mode=False,
            canceled=cancel.is_set(),
            error=stream_error,
        )
