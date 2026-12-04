"""Main Quick Heal + Jarvis PySide6==6.7.2 desktop window with clean thread lifecycle.

Guarantees:
- Every scan, health refresh, and AI chat stream runs on its own QThread.
- `changeEvent` pauses Jarvis HUD animations whenever the window is minimized.
- `closeEvent` cancels active workers, joins every tracked QThread cleanly,
  saves config, and shuts down `ShadowTraceRuntime` without deadlocks.
"""

from __future__ import annotations

import logging
from typing import Optional

from PySide6.QtCore import QEvent, QSize, Qt, QThread
from PySide6.QtGui import QCloseEvent, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from ..adapters import ChatResponse, FileScanVerdict, ShieldStatusSnapshot
from ..assets import IconManager
from ..bootstrap import ShadowTraceRuntime
from ..core.exceptions import ShadowTraceError
from ..llm_assistant import ApiKeyStore, LLMConfigManager
from ..security.advanced_levels import ADVANCED_LEVEL_PRESETS, AdvancedSecurityLevelManager
from .jarvis_hud import HudState
from .llm_settings_panel import LLMSettingsPanel
from .panels import JarvisChatPanel, ProtectionHomePanel, QuarantinePanel, ScannerPanel
from .security_level_panel import SecurityLevelPanel
from .workers import ChatWorker, QuickHealthWorker, ScanWorker

logger = logging.getLogger("shadowtrace.gui.main_window")


class ShadowTraceMainWindow(QMainWindow):
    """Primary Quick Heal + Jarvis desktop window."""

    def __init__(
        self,
        runtime: ShadowTraceRuntime,
        *,
        animations_enabled: bool = True,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self._runtime = runtime
        self._safe_mode = runtime.config.safe_mode or not runtime.initial_health.online
        self._animations_enabled = animations_enabled and not self._safe_mode

        # Track every active QThread + worker reference to prevent premature GC & ensure clean shutdown.
        self._threads: list[tuple[QThread, object]] = []
        self._scan_worker: Optional[ScanWorker] = None
        self._chat_worker: Optional[ChatWorker] = None

        cfg_dir = runtime.config_manager.path.parent
        self._icon_manager = IconManager()
        self._level_manager = AdvancedSecurityLevelManager(cfg_dir / "security_levels.json")
        self._llm_config_manager = LLMConfigManager(cfg_dir / "llm_config.json")
        self._llm_config = self._llm_config_manager.load()
        self._api_key_store = ApiKeyStore()
        self._tray_icon: Optional[QSystemTrayIcon] = None

        self.setWindowTitle("ShadowTrace — Protection Console & Jarvis AI")
        self.resize(1180, 760)
        self.setMinimumSize(940, 620)

        self._build_ui()
        self._setup_system_tray()
        self._bind_shortcuts()
        self._sync_level_badges()
        self._sync_ai_mode_badge()
        self._refresh_quarantine_view()
        self._start_health_check(run_reeval=False)

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        shell = QHBoxLayout(central)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)

        # Left Navigation Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(235)
        sb = QVBoxLayout(sidebar)
        sb.setContentsMargins(14, 18, 14, 16)
        sb.setSpacing(8)

        brand = QLabel("SHADOWTRACE")
        brand.setObjectName("BrandTitle")
        tagline = QLabel("Quick Heal Console · Jarvis HUD")
        tagline.setObjectName("MutedText")
        sb.addWidget(brand)
        sb.addWidget(tagline)
        sb.addSpacing(14)

        self._nav_buttons: list[QPushButton] = []
        nav_items = (
            ("Protection Home", "nav_home"),
            ("Live File Scanner", "nav_scan"),
            ("Quarantine Vault", "nav_quarantine"),
            ("Shadow AI Console", "nav_chat"),
            ("Security Levels", "nav_levels"),
            ("AI Settings", "nav_settings"),
        )
        for idx, (text, icon_name) in enumerate(nav_items):
            btn = QPushButton(f"  {text}")
            btn.setObjectName("NavButton")
            qicon = self._icon_manager.get_qicon(icon_name, size=16)
            if qicon is not None:
                btn.setIcon(qicon)
                btn.setIconSize(QSize(16, 16))
            btn.setToolTip(self._icon_manager.get_spec(icon_name).tooltip)
            btn.clicked.connect(lambda _checked=False, i=idx: self._switch_page(i))
            self._nav_buttons.append(btn)
            sb.addWidget(btn)

        sb.addStretch(1)

        self.anim_checkbox = QCheckBox("Jarvis HUD Animations")
        self.anim_checkbox.setChecked(self._animations_enabled)
        self.anim_checkbox.toggled.connect(self._toggle_animations)
        sb.addWidget(self.anim_checkbox)

        self.footer_mode = QLabel("Mode: Safe Mode" if self._safe_mode else "Mode: Full Protection")
        self.footer_mode.setObjectName("MutedText")
        sb.addWidget(self.footer_mode)

        shell.addWidget(sidebar)

        # Main Content Area
        content_col = QVBoxLayout()
        content_col.setContentsMargins(0, 0, 0, 0)
        content_col.setSpacing(0)

        # Optional Safe-Mode / Config Recovery Notice Banner
        banner_messages: list[str] = []
        if self._runtime.config_result.user_notice:
            banner_messages.append(self._runtime.config_result.user_notice)
        if self._safe_mode:
            banner_messages.append(
                "Safe Mode active: Local static scanning & Quarantine Vault remain fully operational."
            )
        if banner_messages:
            banner = QFrame()
            banner.setObjectName("SafeModeBanner")
            bl = QHBoxLayout(banner)
            bl.setContentsMargins(14, 8, 14, 8)
            lbl = QLabel("  |  ".join(banner_messages))
            lbl.setWordWrap(True)
            lbl.setStyleSheet("color: #FDE68A; font-weight: 600;")
            bl.addWidget(lbl)
            wrapper = QWidget()
            wl = QVBoxLayout(wrapper)
            wl.setContentsMargins(20, 14, 20, 0)
            wl.addWidget(banner)
            content_col.addWidget(wrapper)

        self.stack = QStackedWidget()
        self.home_panel = ProtectionHomePanel(animations_enabled=self._animations_enabled)
        self.scanner_panel = ScannerPanel()
        self.quarantine_panel = QuarantinePanel()
        self.jarvis_panel = JarvisChatPanel()
        self.security_level_panel = SecurityLevelPanel(
            self._level_manager,
            icon_manager=self._icon_manager,
        )
        self.llm_settings_panel = LLMSettingsPanel(
            self._llm_config,
            self._llm_config_manager,
            key_store=self._api_key_store,
        )

        self.stack.addWidget(self.home_panel)
        self.stack.addWidget(self.scanner_panel)
        self.stack.addWidget(self.quarantine_panel)
        self.stack.addWidget(self.jarvis_panel)
        self.stack.addWidget(self.security_level_panel)
        self.stack.addWidget(self.llm_settings_panel)
        content_col.addWidget(self.stack, 1)

        shell.addLayout(content_col, 1)

        # Connect Panel Signals
        self.home_panel.quick_scan_requested.connect(lambda: self._start_health_check(run_reeval=True))
        self.home_panel.open_scanner_requested.connect(lambda: self._switch_page(1))
        self.home_panel.open_jarvis_requested.connect(self._open_jarvis_with_prompt)
        self.home_panel.shield_toggled.connect(self._on_shield_toggled)

        self.scanner_panel.start_scan_requested.connect(self._start_file_scan)
        self.scanner_panel.pause_toggled.connect(self._on_scan_pause_toggled)
        self.scanner_panel.cancel_scan_requested.connect(self._on_scan_cancel)
        self.scanner_panel.quarantine_requested.connect(self._on_quarantine_verdict)
        self.scanner_panel.ask_jarvis_requested.connect(self._open_jarvis_with_prompt)

        self.quarantine_panel.refresh_requested.connect(self._refresh_quarantine_view)
        self.quarantine_panel.restore_requested.connect(self._on_restore_quarantine)

        self.jarvis_panel.send_message_requested.connect(self._start_chat_stream)
        self.jarvis_panel.stop_stream_requested.connect(self._stop_chat_stream)
        self.jarvis_panel.voice_command_requested.connect(self._on_voice_placeholder)

        self.security_level_panel.level_changed.connect(self._on_advanced_level_changed)
        self.llm_settings_panel.settings_updated.connect(self._on_llm_settings_updated)

        self._switch_page(0)

    def _setup_system_tray(self) -> None:
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        tray = QSystemTrayIcon(self)
        icon = self._icon_manager.get_qicon("level_standard", size=24)
        if icon is not None:
            tray.setIcon(icon)
        tray.setToolTip("ShadowTrace Protection — Level: STANDARD")
        tray.show()
        self._tray_icon = tray

    def _sync_level_badges(self) -> None:
        snap = self._level_manager.get_active_settings()
        preset = ADVANCED_LEVEL_PRESETS.get(snap.active_level)
        color = preset.color_hex if preset else "#38BDF8"
        label = snap.active_level.value.upper()
        if snap.gaming_silent_mode:
            label += " · GAMING"
        self.home_panel.set_security_level_badge(label, color)
        if self._tray_icon is not None:
            icon_name = preset.icon_name if preset else "level_custom"
            qicon = self._icon_manager.get_qicon(icon_name, size=24, color=color)
            if qicon is not None:
                self._tray_icon.setIcon(qicon)
            self._tray_icon.setToolTip(f"ShadowTrace Protection — Level: {label}")

    def _on_advanced_level_changed(self, _level: str, _toast: str, _voice_msg: str) -> None:
        self._sync_level_badges()

    def _sync_ai_mode_badge(self) -> None:
        key, _ = self._api_key_store.get_api_key()
        online = bool(
            self._llm_config.cloud_ai_enabled
            and not self._llm_config.local_only_mode
            and key
        )
        detail = self._llm_config.active_model_tier.upper() if online else "LOCAL ONLY"
        self.jarvis_panel.set_ai_mode_badge(online=online, detail=detail)

    def _on_llm_settings_updated(self, updated_cfg: object) -> None:
        self._llm_config = updated_cfg  # type: ignore[assignment]
        self._sync_ai_mode_badge()

    def _bind_shortcuts(self) -> None:
        for idx in range(len(self._nav_buttons)):
            sc = QShortcut(QKeySequence(f"Ctrl+{idx + 1}"), self)
            sc.activated.connect(lambda i=idx: self._switch_page(i))
        quit_sc = QShortcut(QKeySequence("Ctrl+Q"), self)
        quit_sc.activated.connect(self.close)

    def _switch_page(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        for i, btn in enumerate(self._nav_buttons):
            btn.setProperty("active", i == index)
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def _toggle_animations(self, enabled: bool) -> None:
        self._animations_enabled = enabled
        self.home_panel.hud.set_animations_enabled(enabled)

    def _open_jarvis_with_prompt(self, prompt: str) -> None:
        self._switch_page(3)
        if prompt.strip():
            self.jarvis_panel.submit_prompt(prompt)

    def _on_voice_placeholder(self) -> None:
        QMessageBox.information(
            self,
            "Voice Engine (Phase 4)",
            "Voice recognition, wake-word handling, and TTS will connect to this slot in Phase 4.",
        )

    def show_friendly_error(self, title: str, message: str) -> None:
        """Display a non-fatal warning dialog from the global crash handler."""
        QMessageBox.warning(self, title, message)

    # --- Thread Tracking Helper ---
    def _launch_worker(self, worker: object) -> QThread:
        thread = QThread(self)
        worker.moveToThread(thread)  # type: ignore[attr-defined]
        thread.started.connect(worker.run)  # type: ignore[attr-defined]
        pair = (thread, worker)
        self._threads.append(pair)

        def _cleanup() -> None:
            if pair in self._threads:
                self._threads.remove(pair)
            worker.deleteLater()  # type: ignore[attr-defined]
            thread.deleteLater()

        thread.finished.connect(_cleanup)
        thread.start()
        return thread

    # --- Health Check & Quick Scan ---
    def _start_health_check(self, *, run_reeval: bool) -> None:
        self.home_panel.set_scanning_busy(True)
        worker = QuickHealthWorker(
            self._runtime.scanner,
            self._runtime.protection,
            run_reeval=run_reeval,
        )
        thread = self._launch_worker(worker)

        def _on_ready(snapshot: ShieldStatusSnapshot, meta: dict[str, object]) -> None:
            self.home_panel.set_scanning_busy(False)
            note: Optional[str] = None
            if run_reeval:
                if "offline_notice" in meta:
                    note = f"Quick check completed in Safe Mode ({meta['offline_notice']})."
                else:
                    changed = meta.get("changedCount", 0)
                    note = f"Quick Health Scan finished: policy re-evaluated ({changed} gate changes)."
            self.home_panel.apply_snapshot(
                snapshot,
                len(self._runtime.protection.list_quarantined_files()),
                safe_mode=self._safe_mode,
                extra_note=note,
            )
            thread.quit()

        def _on_failed(err_msg: str) -> None:
            self.home_panel.set_scanning_busy(False)
            self.show_friendly_error("Health Check Notice", err_msg)
            thread.quit()

        worker.status_ready.connect(_on_ready)
        worker.status_failed.connect(_on_failed)

    def _on_shield_toggled(self, shield_key: str, enabled: bool) -> None:
        try:
            self._runtime.protection.set_shield(shield_key, enabled)
            self._runtime.config_manager.save(self._runtime.config)
            self._start_health_check(run_reeval=False)
        except (ValueError, OSError) as exc:
            logger.warning("Failed to toggle shield %s: %s", shield_key, exc)
            self.show_friendly_error("Shield Toggle Error", str(exc))

    # --- Non-Blocking File / Folder Scanner ---
    def _start_file_scan(self, target_path: str) -> None:
        if self._scan_worker is not None:
            return
        self.scanner_panel.set_scan_running(True)
        self.home_panel.hud.set_hud_state(HudState.SCANNING, "Scanning...")

        worker = ScanWorker(
            self._runtime.scanner,
            target_path,
            use_backend=not self._safe_mode,
        )
        self._scan_worker = worker
        thread = self._launch_worker(worker)

        def _finish_ui(status_text: str) -> None:
            self._scan_worker = None
            self.scanner_panel.set_scan_running(False)
            self.scanner_panel.progress_label.setText(status_text)
            self._start_health_check(run_reeval=False)
            thread.quit()

        worker.progress_changed.connect(self.scanner_panel.update_progress)
        worker.verdict_ready.connect(self.scanner_panel.append_verdict)
        worker.scan_finished.connect(
            lambda verdicts: _finish_ui(
                f"Scan complete: {len(verdicts)} file(s) inspected."
            )
        )
        worker.scan_canceled.connect(
            lambda verdicts: _finish_ui(
                f"Scan canceled safely after {len(verdicts)} file(s)."
            )
        )
        worker.scan_failed.connect(
            lambda err: (
                _finish_ui(f"Scan stopped: {err}"),
                self.show_friendly_error("Scan Notice", err),
            )
        )

    def _on_scan_pause_toggled(self, paused: bool) -> None:
        if self._scan_worker is None:
            return
        if paused:
            self._scan_worker.pause()
            self.scanner_panel.progress_label.setText("Scan paused — click Resume to continue.")
        else:
            self._scan_worker.resume()
            self.scanner_panel.progress_label.setText("Scan resumed...")

    def _on_scan_cancel(self) -> None:
        if self._scan_worker is not None:
            self._scan_worker.cancel()

    # --- Quarantine & Restore ---
    def _refresh_quarantine_view(self) -> None:
        entries = self._runtime.protection.list_quarantined_files()
        self.quarantine_panel.set_entries(entries)

    def _on_quarantine_verdict(self, verdict: FileScanVerdict) -> None:
        try:
            entry = self._runtime.protection.quarantine_file(
                verdict.path,
                reason="; ".join(verdict.reasons) or "User-confirmed quarantine",
                confidence=max(verdict.risk_score, 0.5),
                confirmed=True,
            )
            self._refresh_quarantine_view()
            self._start_health_check(run_reeval=False)
            QMessageBox.information(
                self,
                "File Quarantined",
                f"Moved safely into Quarantine Vault (ID: {entry.quarantine_id}).\n"
                "You can restore it anytime from the Quarantine Vault tab.",
            )
        except (ShadowTraceError, FileNotFoundError, PermissionError, OSError) as exc:
            logger.warning("Quarantine failed for %s: %s", verdict.path, exc)
            self.show_friendly_error("Quarantine Notice", str(exc))

    def _on_restore_quarantine(self, quarantine_id: str) -> None:
        try:
            restored_path = self._runtime.protection.restore_quarantined_file(quarantine_id)
            self._refresh_quarantine_view()
            self._start_health_check(run_reeval=False)
            QMessageBox.information(
                self,
                "File Restored",
                f"File verified via SHA-256 and restored to:\n{restored_path}",
            )
        except (ShadowTraceError, FileNotFoundError, PermissionError, OSError) as exc:
            logger.warning("Restore failed for %s: %s", quarantine_id, exc)
            self.show_friendly_error("Restore Notice", str(exc))

    # --- Streaming Jarvis AI Chat ---
    def _start_chat_stream(self, _prompt: str) -> None:
        if self._chat_worker is not None:
            return
        self.jarvis_panel.set_streaming(True)
        self.home_panel.hud.set_hud_state(HudState.THINKING, "Jarvis AI")

        worker = ChatWorker(
            self._runtime.chatbot,
            self.jarvis_panel.history,
            active_view="jarvis-desktop",
            shields=self._runtime.protection.get_shields_dict(),
        )
        self._chat_worker = worker
        thread = self._launch_worker(worker)

        def _on_done(resp: ChatResponse) -> None:
            self._chat_worker = None
            self.jarvis_panel.finish_stream(resp.text, error=resp.error)
            self._start_health_check(run_reeval=False)
            thread.quit()

        worker.delta_received.connect(self.jarvis_panel.append_stream_delta)
        worker.stream_finished.connect(_on_done)

    def _stop_chat_stream(self) -> None:
        if self._chat_worker is not None:
            self._chat_worker.cancel()

    # --- Window Lifecycle: Pause on Minimize & Clean Shutdown ---
    def changeEvent(self, event: QEvent) -> None:
        if event.type() == QEvent.Type.WindowStateChange:
            minimized = bool(self.windowState() & Qt.WindowState.WindowMinimized)
            self.home_panel.hud.set_window_minimized(minimized)
        super().changeEvent(event)

    def closeEvent(self, event: QCloseEvent) -> None:
        """Stop animations, cancel active workers, join threads cleanly, and close runtime."""
        logger.info("Shutting down ShadowTrace GUI cleanly...")
        self.home_panel.hud.shutdown()

        if self._scan_worker is not None:
            self._scan_worker.cancel()
        if self._chat_worker is not None:
            self._chat_worker.cancel()

        for thread, _worker in list(self._threads):
            if thread.isRunning():
                thread.quit()
                if not thread.wait(3000):
                    logger.warning("Worker thread did not exit within 3s; terminating cleanly.")
                    thread.terminate()
                    thread.wait(1000)

        try:
            self._runtime.config_manager.save(self._runtime.config)
        except OSError as exc:
            logger.warning("Could not save config on close: %s", exc)

        self._runtime.shutdown()
        event.accept()
