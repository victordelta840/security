"""Non-blocking PySide6==6.7.2 worker objects and thread-safe signal bridges.

All scanning, backend health checks, and AI streaming run strictly inside
dedicated QThread workers communicating with the GUI thread via Qt Signals.
"""

from __future__ import annotations

import logging
import os
import threading
from pathlib import Path
from typing import Optional

from PySide6.QtCore import QObject, Signal, Slot

from ..adapters import (
    ChatMessage,
    ChatResponse,
    ChatbotAdapter,
    FileScanVerdict,
    ProtectionAdapter,
    ScanControl,
    ScanProgressEvent,
    ScannerAdapter,
    ShieldStatusSnapshot,
)
from ..core.exceptions import ScanAbortedError, ShadowTraceError
from ..core.path_guard import to_os_readable_path

logger = logging.getLogger("shadowtrace.gui.workers")


class ErrorBridge(QObject):
    """Thread-safe bridge forwarding global crash-hook errors onto the GUI thread."""

    friendly_error = Signal(str, str)

    def emit_error(self, title: str, message: str) -> None:
        self.friendly_error.emit(title, message)


class ScanWorker(QObject):
    """Background file/directory scan worker supporting pause, resume, and cancel."""

    progress_changed = Signal(object)  # ScanProgressEvent
    verdict_ready = Signal(object)  # FileScanVerdict
    scan_finished = Signal(list)  # list[FileScanVerdict]
    scan_canceled = Signal(list)  # partial list[FileScanVerdict]
    scan_failed = Signal(str)

    def __init__(
        self,
        scanner: ScannerAdapter,
        target_path: Path | str,
        *,
        use_backend: bool = True,
        override_system_guard: bool = False,
    ) -> None:
        super().__init__()
        self._scanner = scanner
        self._target = target_path
        self._use_backend = use_backend
        self._override_system_guard = override_system_guard
        self.control = ScanControl()

    def pause(self) -> None:
        self.control.pause()

    def resume(self) -> None:
        self.control.resume()

    def cancel(self) -> None:
        self.control.cancel()

    @Slot()
    def run(self) -> None:
        """Execute scan inside a worker QThread without blocking the GUI."""
        verdicts: list[FileScanVerdict] = []

        def _on_progress(evt: ScanProgressEvent) -> None:
            self.progress_changed.emit(evt)

        try:
            target = Path(self._target)
            if os.path.isdir(to_os_readable_path(target)):
                results = self._scanner.scan_directory(
                    target,
                    control=self.control,
                    on_progress=_on_progress,
                    use_backend=self._use_backend,
                    override_system_guard=self._override_system_guard,
                )
                for verdict in results:
                    verdicts.append(verdict)
                    self.verdict_ready.emit(verdict)
            else:
                verdict = self._scanner.scan_file(
                    target,
                    control=self.control,
                    use_backend=self._use_backend,
                    override_system_guard=self._override_system_guard,
                )
                verdicts.append(verdict)
                self.verdict_ready.emit(verdict)
                self.progress_changed.emit(
                    ScanProgressEvent(
                        current_file=verdict.path,
                        scanned_count=1,
                        total_count=1,
                        threats_found=1 if verdict.decision in ("BLOCK", "WARN") else 0,
                        skipped_count=1 if verdict.decision == "SKIPPED" else 0,
                    )
                )
            self.scan_finished.emit(verdicts)
        except ScanAbortedError:
            logger.info("Background scan canceled cleanly by user.")
            self.scan_canceled.emit(verdicts)
        except ShadowTraceError as exc:
            logger.warning("Scan rejected safely: %s", exc)
            self.scan_failed.emit(exc.user_message)
        except (FileNotFoundError, PermissionError, OSError, ValueError) as exc:
            logger.error("Unexpected I/O error in ScanWorker: %s", exc)
            self.scan_failed.emit(f"Scan stopped safely due to an OS error: {exc}")


class QuickHealthWorker(QObject):
    """Runs Quick Heal policy re-evaluation + audit status check off the GUI thread."""

    status_ready = Signal(object, dict)  # ShieldStatusSnapshot, reeval summary
    status_failed = Signal(str)

    def __init__(
        self,
        scanner: ScannerAdapter,
        protection: ProtectionAdapter,
        *,
        run_reeval: bool = False,
    ) -> None:
        super().__init__()
        self._scanner = scanner
        self._protection = protection
        self._run_reeval = run_reeval

    @Slot()
    def run(self) -> None:
        reeval_meta: dict[str, object] = {}
        try:
            if self._run_reeval:
                try:
                    reeval_meta = self._scanner.reevaluate_all_scans()
                except ShadowTraceError as exc:
                    reeval_meta = {"offline_notice": exc.user_message}
            snapshot: ShieldStatusSnapshot = self._protection.get_status_snapshot()
            self.status_ready.emit(snapshot, reeval_meta)
        except (ShadowTraceError, OSError, ValueError) as exc:
            logger.warning("QuickHealthWorker error: %s", exc)
            self.status_failed.emit(str(exc))


class ChatWorker(QObject):
    """Streams AI Security Advisor replies from ChatbotAdapter off the GUI thread."""

    delta_received = Signal(str)
    stream_finished = Signal(object)  # ChatResponse

    def __init__(
        self,
        chatbot: ChatbotAdapter,
        messages: list[ChatMessage],
        *,
        active_view: str = "jarvis-desktop",
        selected_scan_id: Optional[str] = None,
        shields: Optional[dict[str, bool]] = None,
    ) -> None:
        super().__init__()
        self._chatbot = chatbot
        self._messages = list(messages)
        self._active_view = active_view
        self._selected_scan_id = selected_scan_id
        self._shields = dict(shields or {})
        self._cancel_event = threading.Event()

    def cancel(self) -> None:
        self._cancel_event.set()
        self._chatbot.cancel_active_stream()

    @Slot()
    def run(self) -> None:
        try:
            response = self._chatbot.ask_stream(
                self._messages,
                on_delta=lambda chunk: self.delta_received.emit(chunk),
                active_view=self._active_view,
                selected_scan_id=self._selected_scan_id,
                shields=self._shields,
                cancel_event=self._cancel_event,
            )
            self.stream_finished.emit(response)
        except (ShadowTraceError, OSError, RuntimeError) as exc:
            logger.error("ChatWorker failure: %s", exc)
            self.stream_finished.emit(
                ChatResponse(
                    text="",
                    used_safe_mode=True,
                    error=f"AI Advisor stream failed safely: {exc}",
                )
            )
