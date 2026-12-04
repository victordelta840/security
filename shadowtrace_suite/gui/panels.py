"""Quick Heal + Jarvis interactive PySide6==6.7.2 workspace panels.

Panels:
- ProtectionHomePanel: Shield status hero with JarvisHudWidget, 4 shield toggles,
  one-click Quick Health Scan, and KPI cards.
- ScannerPanel: Non-blocking file/folder scan controls (Start / Pause / Resume / Cancel),
  live progress bar, verdicts table, and confirmation-guarded Quarantine action.
- QuarantinePanel: Reversible vault viewer with SHA-256 verified Restore action.
- JarvisChatPanel: Streaming Jarvis AI Security Advisor console with safe HTML escaping,
  quick prompts, interruptible Stop Stream control, and Phase 4 voice hook.
"""

from __future__ import annotations

import html
from typing import Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QTextCursor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from ..adapters import ChatMessage, FileScanVerdict, ScanProgressEvent, ShieldStatusSnapshot
from ..core.quarantine import QuarantineEntry
from .jarvis_hud import HudState, JarvisHudWidget


def _make_card() -> QFrame:
    card = QFrame()
    card.setObjectName("Card")
    return card


class ProtectionHomePanel(QWidget):
    """Quick Heal–style Protection Home with Jarvis HUD orb and 4 real-time shields."""

    quick_scan_requested = Signal()
    open_scanner_requested = Signal()
    open_jarvis_requested = Signal(str)
    shield_toggled = Signal(str, bool)

    def __init__(
        self,
        *,
        animations_enabled: bool = True,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 20)
        root.setSpacing(16)

        # Hero Card
        hero = _make_card()
        hero_layout = QHBoxLayout(hero)
        hero_layout.setContentsMargins(20, 18, 20, 18)
        hero_layout.setSpacing(20)

        self.hud = JarvisHudWidget(animations_enabled=animations_enabled)
        hero_layout.addWidget(self.hud, 0, Qt.AlignmentFlag.AlignCenter)

        info_col = QVBoxLayout()
        info_col.setSpacing(8)
        self.status_title = QLabel("System Protected")
        self.status_title.setObjectName("SectionTitle")
        self.status_detail = QLabel(
            "All real-time supply-chain shields are active. Static-only file inspection is ready."
        )
        self.status_detail.setObjectName("MutedText")
        self.status_detail.setWordWrap(True)

        self.backend_label = QLabel("Engine: Connecting...")
        self.backend_label.setObjectName("MutedText")

        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)
        self.btn_quick_scan = QPushButton("Quick Health Scan")
        self.btn_quick_scan.setObjectName("PrimaryButton")
        self.btn_quick_scan.clicked.connect(self.quick_scan_requested.emit)

        self.btn_custom_scan = QPushButton("Scan File / Folder")
        self.btn_custom_scan.clicked.connect(self.open_scanner_requested.emit)

        self.btn_ask_jarvis = QPushButton("Ask Jarvis AI")
        self.btn_ask_jarvis.setObjectName("JarvisButton")
        self.btn_ask_jarvis.clicked.connect(
            lambda: self.open_jarvis_requested.emit(
                "Give me a quick protection health summary and highlight any blocked or warned scans."
            )
        )

        btn_row.addWidget(self.btn_quick_scan)
        btn_row.addWidget(self.btn_custom_scan)
        btn_row.addWidget(self.btn_ask_jarvis)
        btn_row.addStretch(1)

        info_col.addWidget(self.status_title)
        info_col.addWidget(self.status_detail)
        info_col.addWidget(self.backend_label)
        info_col.addSpacing(6)
        info_col.addLayout(btn_row)
        hero_layout.addLayout(info_col, 1)
        root.addWidget(hero)

        # KPI Row
        kpi_grid = QGridLayout()
        kpi_grid.setSpacing(12)
        self._kpi_shields = self._build_kpi_card("Active Shields", "4 / 4")
        self._kpi_level = self._build_kpi_card("Security Profile", "BALANCED")
        self._kpi_audit = self._build_kpi_card("Audit Chain", "Checking...")
        self._kpi_quarantine = self._build_kpi_card("Quarantine Vault", "0 files")

        for idx, (card, _lbl) in enumerate(
            (self._kpi_shields, self._kpi_level, self._kpi_audit, self._kpi_quarantine)
        ):
            kpi_grid.addWidget(card, 0, idx)
        root.addLayout(kpi_grid)

        # 4 Real-Time Shield Toggles Card
        shields_card = _make_card()
        shields_outer = QVBoxLayout(shields_card)
        shields_outer.setContentsMargins(18, 16, 18, 16)
        shields_outer.setSpacing(12)

        shields_hdr = QLabel("Real-Time Protection Modules")
        shields_hdr.setStyleSheet("font-size: 14px; font-weight: 700; color: #F9FAFB;")
        shields_outer.addWidget(shields_hdr)

        grid = QGridLayout()
        grid.setSpacing(12)
        self._shield_checks: dict[str, QCheckBox] = {}
        shield_defs = [
            (
                "lockfileIntegrity",
                "Lockfile Integrity Shield",
                "SHA-512 tampering & SSRF URL guard",
            ),
            (
                "installHookGuard",
                "Install-Hook Guard",
                "Blocks suspicious postinstall scripts & shells",
            ),
            (
                "typosquatShield",
                "Typosquat & Confusion Shield",
                "Homoglyph & internal namespace lock",
            ),
            (
                "workflowFirewall",
                "CI/CD Workflow Firewall",
                "Unpinned Actions & secrets exfiltration guard",
            ),
        ]

        for i, (key, title, desc) in enumerate(shield_defs):
            box = QFrame()
            box.setStyleSheet(
                "QFrame { background-color: #0B1120; border: 1px solid #1F2937; border-radius: 8px; }"
            )
            bl = QVBoxLayout(box)
            bl.setContentsMargins(12, 10, 12, 10)
            bl.setSpacing(4)
            cb = QCheckBox(title)
            cb.setChecked(True)
            cb.toggled.connect(lambda checked, k=key: self.shield_toggled.emit(k, checked))
            sub = QLabel(desc)
            sub.setObjectName("MutedText")
            sub.setWordWrap(True)
            bl.addWidget(cb)
            bl.addWidget(sub)
            self._shield_checks[key] = cb
            grid.addWidget(box, i // 2, i % 2)

        shields_outer.addLayout(grid)
        root.addWidget(shields_card)
        root.addStretch(1)

    @staticmethod
    def _build_kpi_card(label: str, initial_value: str) -> tuple[QFrame, QLabel]:
        card = _make_card()
        layout = QVBoxLayout(card)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(4)
        title = QLabel(label)
        title.setObjectName("MutedText")
        value = QLabel(initial_value)
        value.setObjectName("MetricValue")
        layout.addWidget(title)
        layout.addWidget(value)
        return card, value

    def set_security_level_badge(self, label: str, color_hex: str) -> None:
        """Keep the active 5-level security badge always visible on the dashboard."""
        self._kpi_level[1].setText(label.upper())
        self._kpi_level[1].setStyleSheet(
            f"color: {color_hex}; font-size: 20px; font-weight: 700;"
        )

    def set_scanning_busy(self, busy: bool) -> None:
        self.btn_quick_scan.setEnabled(not busy)
        self.btn_quick_scan.setText("Running Health Scan..." if busy else "Quick Health Scan")
        if busy:
            self.hud.set_hud_state(HudState.SCANNING, "Health Check")

    def apply_snapshot(
        self,
        snapshot: ShieldStatusSnapshot,
        quarantine_count: int,
        *,
        safe_mode: bool = False,
        extra_note: Optional[str] = None,
    ) -> None:
        """Refresh hero posture, shield checkboxes, and KPI tiles safely."""
        for key, cb in self._shield_checks.items():
            target = snapshot.shields.get(key, True)
            if cb.isChecked() != target:
                cb.blockSignals(True)
                cb.setChecked(target)
                cb.blockSignals(False)

        self._kpi_shields[1].setText(
            f"{snapshot.active_shield_count} / {snapshot.total_shield_count}"
        )
        self._kpi_level[1].setText(snapshot.security_level.value.upper())
        self._kpi_quarantine[1].setText(
            f"{quarantine_count} file" if quarantine_count == 1 else f"{quarantine_count} files"
        )

        if snapshot.audit_chain_valid is True:
            self._kpi_audit[1].setText("VERIFIED")
            self._kpi_audit[1].setStyleSheet("color: #10B981; font-size: 20px; font-weight: 700;")
        elif snapshot.audit_chain_valid is False:
            self._kpi_audit[1].setText("TAMPERED")
            self._kpi_audit[1].setStyleSheet("color: #EF4444; font-size: 20px; font-weight: 700;")
        else:
            self._kpi_audit[1].setText("OFFLINE")
            self._kpi_audit[1].setStyleSheet("color: #F59E0B; font-size: 20px; font-weight: 700;")

        engine_txt = "Online (ShadowTrace API)" if snapshot.backend_online else "Offline (Safe-Mode Local Engine)"
        if safe_mode:
            engine_txt += " · Safe Mode"
        self.backend_label.setText(f"Engine: {engine_txt}")

        if snapshot.audit_chain_valid is False:
            self.hud.set_hud_state(HudState.CRITICAL, "Audit Alert")
            self.status_title.setText("Audit Integrity Alert")
            self.status_detail.setText(
                extra_note or "Hash-chained audit ledger failed verification. Inspect immediately."
            )
        elif snapshot.active_shield_count < snapshot.total_shield_count:
            self.hud.set_hud_state(
                HudState.ATTENTION,
                f"{snapshot.active_shield_count}/{snapshot.total_shield_count} Shields",
            )
            self.status_title.setText("Protection Partially Enabled")
            self.status_detail.setText(
                extra_note or "One or more real-time protection modules are turned off."
            )
        else:
            self.hud.set_hud_state(
                HudState.PROTECTED,
                f"{snapshot.active_shield_count}/{snapshot.total_shield_count} Shields",
            )
            self.status_title.setText("System Protected")
            self.status_detail.setText(
                extra_note or "All real-time supply-chain shields are enabled and healthy."
            )


class ScannerPanel(QWidget):
    """Non-blocking static file/folder scanner with Pause/Resume/Cancel & Confirm Quarantine."""

    start_scan_requested = Signal(str)
    pause_toggled = Signal(bool)
    cancel_scan_requested = Signal()
    quarantine_requested = Signal(object)  # FileScanVerdict
    ask_jarvis_requested = Signal(str)

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._verdicts: list[FileScanVerdict] = []
        self._is_paused = False

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 20)
        root.setSpacing(14)

        hdr = QLabel("Static File & Folder Scanner")
        hdr.setObjectName("SectionTitle")
        sub = QLabel(
            "Files are streamed in chunks in read-only mode (never executed). "
            "Critical OS folders and ShadowTrace's own folder are protected by default."
        )
        sub.setObjectName("MutedText")
        sub.setWordWrap(True)
        root.addWidget(hdr)
        root.addWidget(sub)

        # Target picker card
        picker_card = _make_card()
        picker_layout = QVBoxLayout(picker_card)
        picker_layout.setContentsMargins(16, 14, 16, 14)
        picker_layout.setSpacing(10)

        path_row = QHBoxLayout()
        path_row.setSpacing(8)
        self.path_input = QLineEdit()
        self.path_input.setPlaceholderText("Select a file or folder to inspect statically...")
        self.btn_pick_file = QPushButton("Browse File")
        self.btn_pick_file.clicked.connect(self._browse_file)
        self.btn_pick_folder = QPushButton("Browse Folder")
        self.btn_pick_folder.clicked.connect(self._browse_folder)
        path_row.addWidget(self.path_input, 1)
        path_row.addWidget(self.btn_pick_file)
        path_row.addWidget(self.btn_pick_folder)
        picker_layout.addLayout(path_row)

        ctrl_row = QHBoxLayout()
        ctrl_row.setSpacing(8)
        self.btn_start = QPushButton("Start Scan")
        self.btn_start.setObjectName("PrimaryButton")
        self.btn_start.clicked.connect(self._emit_start)

        self.btn_pause = QPushButton("Pause")
        self.btn_pause.setEnabled(False)
        self.btn_pause.clicked.connect(self._toggle_pause)

        self.btn_cancel = QPushButton("Cancel")
        self.btn_cancel.setObjectName("DangerButton")
        self.btn_cancel.setEnabled(False)
        self.btn_cancel.clicked.connect(self.cancel_scan_requested.emit)

        ctrl_row.addWidget(self.btn_start)
        ctrl_row.addWidget(self.btn_pause)
        ctrl_row.addWidget(self.btn_cancel)
        ctrl_row.addStretch(1)
        picker_layout.addLayout(ctrl_row)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_label = QLabel("Idle — select a target to begin scanning.")
        self.progress_label.setObjectName("MutedText")
        picker_layout.addWidget(self.progress_bar)
        picker_layout.addWidget(self.progress_label)
        root.addWidget(picker_card)

        # Results Table
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["Decision", "Risk", "File Path", "Integrity", "Findings"]
        )
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        root.addWidget(self.table, 1)

        # Action row for selected row
        action_row = QHBoxLayout()
        action_row.setSpacing(10)
        self.btn_quarantine = QPushButton("Quarantine Selected (Reversible)")
        self.btn_quarantine.setObjectName("DangerButton")
        self.btn_quarantine.clicked.connect(self._request_quarantine_selected)

        self.btn_explain = QPushButton("Ask Jarvis About Selected")
        self.btn_explain.setObjectName("JarvisButton")
        self.btn_explain.clicked.connect(self._request_explain_selected)

        action_row.addWidget(self.btn_quarantine)
        action_row.addWidget(self.btn_explain)
        action_row.addStretch(1)
        root.addLayout(action_row)

    def _browse_file(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(self, "Select File to Scan")
        if file_path:
            self.path_input.setText(file_path)

    def _browse_folder(self) -> None:
        folder_path = QFileDialog.getExistingDirectory(self, "Select Folder to Scan")
        if folder_path:
            self.path_input.setText(folder_path)

    def _emit_start(self) -> None:
        target = self.path_input.text().strip()
        if not target:
            QMessageBox.information(self, "Select Target", "Choose a file or folder path first.")
            return
        self.clear_results()
        self.start_scan_requested.emit(target)

    def _toggle_pause(self) -> None:
        self._is_paused = not self._is_paused
        self.btn_pause.setText("Resume" if self._is_paused else "Pause")
        self.pause_toggled.emit(self._is_paused)

    def set_scan_running(self, running: bool) -> None:
        self._is_paused = False
        self.btn_start.setEnabled(not running)
        self.btn_pick_file.setEnabled(not running)
        self.btn_pick_folder.setEnabled(not running)
        self.btn_pause.setEnabled(running)
        self.btn_pause.setText("Pause")
        self.btn_cancel.setEnabled(running)
        if running:
            self.progress_bar.setValue(0)
            self.progress_label.setText("Scanning target in background thread...")

    def clear_results(self) -> None:
        self._verdicts.clear()
        self.table.setRowCount(0)

    def update_progress(self, evt: ScanProgressEvent) -> None:
        pct = int((evt.scanned_count / max(1, evt.total_count)) * 100)
        self.progress_bar.setValue(pct)
        self.progress_label.setText(
            f"Scanned {evt.scanned_count}/{evt.total_count} · "
            f"Threats: {evt.threats_found} · Skipped: {evt.skipped_count} · {evt.current_file}"
        )

    def append_verdict(self, verdict: FileScanVerdict) -> None:
        self._verdicts.append(verdict)
        row = self.table.rowCount()
        self.table.insertRow(row)

        dec_item = QTableWidgetItem(verdict.decision)
        if verdict.decision == "BLOCK":
            dec_item.setForeground(QColor("#F87171"))
        elif verdict.decision == "WARN":
            dec_item.setForeground(QColor("#FBBF24"))
        elif verdict.decision == "ALLOW":
            dec_item.setForeground(QColor("#34D399"))
        else:
            dec_item.setForeground(QColor("#9CA3AF"))

        risk_item = QTableWidgetItem(f"{int(round(verdict.risk_score * 100))}%")
        path_item = QTableWidgetItem(verdict.path)
        corrupt_item = QTableWidgetItem("CORRUPTED" if verdict.corrupted else "OK")
        reason_item = QTableWidgetItem("; ".join(verdict.reasons))

        self.table.setItem(row, 0, dec_item)
        self.table.setItem(row, 1, risk_item)
        self.table.setItem(row, 2, path_item)
        self.table.setItem(row, 3, corrupt_item)
        self.table.setItem(row, 4, reason_item)

    def _selected_verdict(self) -> Optional[FileScanVerdict]:
        row = self.table.currentRow()
        if row < 0 or row >= len(self._verdicts):
            return None
        return self._verdicts[row]

    def _request_quarantine_selected(self) -> None:
        verdict = self._selected_verdict()
        if verdict is None:
            QMessageBox.information(self, "No File Selected", "Select a scanned file row first.")
            return
        reply = QMessageBox.question(
            self,
            "Confirm Quarantine",
            f"Move this file into the protected reversible Quarantine Vault?\n\n"
            f"File: {verdict.path}\n"
            f"Decision: {verdict.decision} ({int(round(verdict.risk_score * 100))}% risk)\n\n"
            "The file will NOT be permanently deleted and can be restored anytime from Quarantine Vault.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.quarantine_requested.emit(verdict)

    def _request_explain_selected(self) -> None:
        verdict = self._selected_verdict()
        if verdict is None:
            QMessageBox.information(self, "No File Selected", "Select a scanned file row first.")
            return
        prompt = (
            f"Explain the scan verdict for '{verdict.path}' "
            f"(decision={verdict.decision}, risk={int(round(verdict.risk_score * 100))}%, "
            f"reasons={'; '.join(verdict.reasons)}) and suggest safe next steps."
        )
        self.ask_jarvis_requested.emit(prompt)


class QuarantinePanel(QWidget):
    """Reversible Quarantine Vault browser with SHA-256 verified Restore."""

    refresh_requested = Signal()
    restore_requested = Signal(str)

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._entries: list[QuarantineEntry] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 20)
        root.setSpacing(14)

        hdr = QLabel("Protected Quarantine Vault")
        hdr.setObjectName("SectionTitle")
        sub = QLabel(
            "Quarantined files are stored in non-executable encrypted form with SHA-256 metadata. "
            "Nothing is permanently deleted automatically."
        )
        sub.setObjectName("MutedText")
        sub.setWordWrap(True)
        root.addWidget(hdr)
        root.addWidget(sub)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["Vault ID", "Original Path", "Confidence", "Reason", "Quarantined At"]
        )
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        root.addWidget(self.table, 1)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)
        self.btn_refresh = QPushButton("Refresh Vault")
        self.btn_refresh.clicked.connect(self.refresh_requested.emit)
        self.btn_restore = QPushButton("Restore Selected File")
        self.btn_restore.setObjectName("PrimaryButton")
        self.btn_restore.clicked.connect(self._confirm_restore)
        btn_row.addWidget(self.btn_refresh)
        btn_row.addWidget(self.btn_restore)
        btn_row.addStretch(1)
        root.addLayout(btn_row)

    def set_entries(self, entries: list[QuarantineEntry]) -> None:
        self._entries = list(entries)
        self.table.setRowCount(0)
        for entry in self._entries:
            row = self.table.rowCount()
            self.table.insertRow(row)
            self.table.setItem(row, 0, QTableWidgetItem(entry.quarantine_id))
            self.table.setItem(row, 1, QTableWidgetItem(entry.original_path))
            self.table.setItem(row, 2, QTableWidgetItem(f"{int(round(entry.confidence * 100))}%"))
            self.table.setItem(row, 3, QTableWidgetItem(entry.reason))
            self.table.setItem(row, 4, QTableWidgetItem(entry.quarantined_at[:19].replace("T", " ")))

    def _confirm_restore(self) -> None:
        row = self.table.currentRow()
        if row < 0 or row >= len(self._entries):
            QMessageBox.information(self, "No Vault Item Selected", "Select a quarantined file first.")
            return
        entry = self._entries[row]
        reply = QMessageBox.question(
            self,
            "Confirm Restore",
            f"Restore file '{entry.original_path}' from Quarantine Vault?\n"
            f"SHA-256 integrity will be verified before restoring.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.restore_requested.emit(entry.quarantine_id)


class JarvisChatPanel(QWidget):
    """Streaming Jarvis AI Security Advisor console with safe rendering & Phase 4 voice hook."""

    send_message_requested = Signal(str)
    stop_stream_requested = Signal()
    voice_command_requested = Signal()

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._history: list[ChatMessage] = []
        self._streaming_buffer = ""

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 20)
        root.setSpacing(12)

        hdr_row = QHBoxLayout()
        hdr = QLabel("Shadow / Jarvis AI Security Advisor")
        hdr.setObjectName("SectionTitle")
        self.ai_mode_badge = QLabel("OFFLINE FALLBACK")
        self.ai_mode_badge.setStyleSheet(
            "background-color: #1F2937; color: #FBBF24; border: 1px solid #374151; "
            "border-radius: 6px; padding: 3px 8px; font-size: 11px; font-weight: 700;"
        )
        self.btn_copy_last = QPushButton("Copy Last Reply")
        self.btn_copy_last.setToolTip("Copy Shadow's most recent response to the clipboard")
        self.btn_copy_last.clicked.connect(self._copy_last_reply)
        self.btn_voice = QPushButton("Voice Input")
        self.btn_voice.setToolTip("Connects to the Voice Engine & Shadow LLM Bridge")
        self.btn_voice.clicked.connect(self.voice_command_requested.emit)
        hdr_row.addWidget(hdr)
        hdr_row.addSpacing(8)
        hdr_row.addWidget(self.ai_mode_badge)
        hdr_row.addStretch(1)
        hdr_row.addWidget(self.btn_copy_last)
        hdr_row.addWidget(self.btn_voice)
        root.addLayout(hdr_row)

        # Quick prompts
        prompt_row = QHBoxLayout()
        prompt_row.setSpacing(8)
        for label, prompt in (
            ("Health Summary", "Give me a protection summary of my current scans and shields."),
            ("Top Threat Fix", "Which threat has the highest risk and how do I fix it?"),
            ("Hinglish Help", "Mere system ka security status simple Hinglish mein samjhao."),
        ):
            btn = QPushButton(label)
            btn.clicked.connect(lambda _checked=False, p=prompt: self.submit_prompt(p))
            prompt_row.addWidget(btn)
        prompt_row.addStretch(1)
        root.addLayout(prompt_row)

        self.transcript = QTextEdit()
        self.transcript.setReadOnly(True)
        self.transcript.setPlaceholderText(
            "Ask Jarvis about threats, remediation commands, lockfile risks, or quarantine actions..."
        )
        root.addWidget(self.transcript, 1)

        input_row = QHBoxLayout()
        input_row.setSpacing(8)
        self.input_box = QLineEdit()
        self.input_box.setPlaceholderText("Type a security question (English / Hindi / Hinglish)...")
        self.input_box.returnPressed.connect(self._on_send_clicked)

        self.btn_send = QPushButton("Send")
        self.btn_send.setObjectName("JarvisButton")
        self.btn_send.clicked.connect(self._on_send_clicked)

        self.btn_stop = QPushButton("Stop")
        self.btn_stop.setObjectName("DangerButton")
        self.btn_stop.setEnabled(False)
        self.btn_stop.clicked.connect(self.stop_stream_requested.emit)

        self.btn_clear = QPushButton("Clear")
        self.btn_clear.clicked.connect(self.clear_chat)

        input_row.addWidget(self.input_box, 1)
        input_row.addWidget(self.btn_send)
        input_row.addWidget(self.btn_stop)
        input_row.addWidget(self.btn_clear)
        root.addLayout(input_row)

    @property
    def history(self) -> list[ChatMessage]:
        return list(self._history)

    def set_ai_mode_badge(self, *, online: bool, detail: str = "") -> None:
        if online:
            text = f"ONLINE AI ({detail})" if detail else "ONLINE AI (CLAUDE)"
            self.ai_mode_badge.setText(text)
            self.ai_mode_badge.setStyleSheet(
                "background-color: #064E3B; color: #34D399; border: 1px solid #10B981; "
                "border-radius: 6px; padding: 3px 8px; font-size: 11px; font-weight: 700;"
            )
        else:
            text = f"OFFLINE MODE ({detail})" if detail else "OFFLINE FALLBACK"
            self.ai_mode_badge.setText(text)
            self.ai_mode_badge.setStyleSheet(
                "background-color: #1F2937; color: #FBBF24; border: 1px solid #374151; "
                "border-radius: 6px; padding: 3px 8px; font-size: 11px; font-weight: 700;"
            )

    def _copy_last_reply(self) -> None:
        for msg in reversed(self._history):
            if msg.role != "user":
                cb = QApplication.clipboard()
                if cb is not None:
                    cb.setText(msg.text)
                return

    def clear_chat(self) -> None:
        self._history.clear()
        self._streaming_buffer = ""
        self.transcript.clear()

    def submit_prompt(self, text: str) -> None:
        cleaned = text.strip()
        if not cleaned or not self.btn_send.isEnabled():
            return
        self.input_box.setText(cleaned)
        self._on_send_clicked()

    def _on_send_clicked(self) -> None:
        text = self.input_box.text().strip()
        if not text:
            return
        self.input_box.clear()
        self._history.append(ChatMessage(role="user", text=text))
        self._streaming_buffer = ""
        self._render_transcript()
        self.send_message_requested.emit(text)

    def set_streaming(self, streaming: bool) -> None:
        self.btn_send.setEnabled(not streaming)
        self.input_box.setEnabled(not streaming)
        self.btn_stop.setEnabled(streaming)

    def append_stream_delta(self, delta: str) -> None:
        self._streaming_buffer += delta
        self._render_transcript(in_flight=True)

    def finish_stream(self, final_text: str, error: Optional[str] = None) -> None:
        body = final_text.strip() or self._streaming_buffer.strip()
        if error:
            body = f"{body}\n\n[Notice: {error}]".strip() if body else f"[Notice: {error}]"
        if body:
            self._history.append(ChatMessage(role="model", text=body))
        self._streaming_buffer = ""
        self.set_streaming(False)
        self._render_transcript(in_flight=False)

    def _render_transcript(self, *, in_flight: bool = False) -> None:
        blocks: list[str] = []
        for msg in self._history:
            role_label = "You" if msg.role == "user" else "Jarvis AI"
            color = "#34D399" if msg.role == "user" else "#22D3EE"
            safe_text = html.escape(msg.text).replace("\n", "<br>")
            blocks.append(
                f"<div style='margin-bottom:10px;'>"
                f"<b style='color:{color};'>{role_label}:</b><br>"
                f"<span style='color:#E5E7EB;'>{safe_text}</span>"
                f"</div>"
            )
        if in_flight:
            safe_live = html.escape(self._streaming_buffer or "Thinking...").replace("\n", "<br>")
            blocks.append(
                f"<div style='margin-bottom:10px;'>"
                f"<b style='color:#22D3EE;'>Jarvis AI:</b><br>"
                f"<span style='color:#E5E7EB;'>{safe_live}</span>"
                f"</div>"
            )
        self.transcript.setHtml("".join(blocks))
        cursor = self.transcript.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        self.transcript.setTextCursor(cursor)
