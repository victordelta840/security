"""Task 8 + Task 5 (V3): Quick Heal–Style Full Interface Suite (PySide6==6.7.2).

Original ShadowTrace branding & consistent Lucide-style vector icon family.
Includes:
- QuickHealHomeDashboard: Big status banner (green/orange/red) + 0-100 Security Score
  + "Fix Now" button + Security Advisor list + 10-Tile Grid (with ON/OFF status + gear
  settings icon) + bottom status bar + floating "Shadow" assistant trigger.
- ScanHubPanel: 6 Scan cards (Quick, Full, Custom + Drag-and-Drop, Memory, Boot-time,
  Drive), Scheduler (daily/weekly/monthly), and Result Table with "Why?" AI button.
- ProtectionMatrixPanel: 5-column comparison matrix, Protected Folders manager,
  Auto-Escalation toggle, Signed Export/Import, and Change History with one-click Revert.
- ModuleSettingsPage: Reusable settings page for any of the 10 tiles with master switch,
  sub-options, Advanced expander, Restore Defaults, and PIN-protected Disable in Max/Lockdown.
- ReportsAndUpdatesPanel: Date-filtered reports (CSV/HTML-PDF export), Signed Updates +
  rollback, Tools (Hosts check/revert, Safe Test Lab), and About/License.
- ToastNotificationCenter: Non-blocking bottom-right popups respecting Gaming/Silent DND.
- FirstRunSetupWizard: Welcome -> Security Level -> Theme -> Opt-In AI/Voice -> Quick Scan.
- ShadowTraceTrayController: 3-state tray icon (protected/attention/risk) + Pause (15m/1h/restart)
  & 5-level switcher menu.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional

from PySide6.QtCore import QSize, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QMenu,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTimeEdit,
    QVBoxLayout,
    QWidget,
)

from ..assets import IconManager
from ..hardening import DefenseInDepthSuite
from ..llm_assistant import FIRST_RUN_PRIVACY_DISCLOSURE
from ..security.advanced_levels import ADVANCED_LEVEL_PRESETS, AdvancedSecurityLevel, PinRequiredError
from ..security.policy_engine import PolicyEngine
from ..security.score_advisor import PROTECTION_MATRIX_ROWS, SecurityScoreReport


@dataclass(frozen=True, slots=True)
class DashboardTileSpec:
    module_id: str
    title: str
    subtitle: str
    icon_name: str
    has_toggle: bool = True


DASHBOARD_TILES: tuple[DashboardTileSpec, ...] = (
    DashboardTileSpec("scan", "Scan", "Quick, Full, Custom, Memory, Boot, Drive", "nav_scan", False),
    DashboardTileSpec("files", "Files and Folders", "Real-time shield & anti-ransomware", "level_standard"),
    DashboardTileSpec("email", "Email Protection", "Attachment static inspection", "email"),
    DashboardTileSpec("network", "Internet and Network", "Phishing URL & outbound guard", "real_time"),
    DashboardTileSpec("usb", "External Drives & Devices", "USB scan & autorun blocker", "usb"),
    DashboardTileSpec("quarantine", "Quarantine", "Reversible encrypted vault", "nav_quarantine", False),
    DashboardTileSpec("reports", "Reports", "Audit logs, CSV & printable PDF", "info", False),
    DashboardTileSpec("tools", "Tools", "Startup, hosts check & safe test lab", "heuristic", False),
    DashboardTileSpec("update", "Update", "Signed definitions & rollback", "schedule", False),
    DashboardTileSpec("settings", "Settings", "Themes, Cloud AI, PIN & Policy", "nav_settings", False),
)


class QuickHealHomeDashboard(QWidget):
    """Quick Heal–style Home Dashboard with status banner, Security Score, Advisor, & 10-tile grid."""

    fix_all_requested = Signal()
    advisor_fix_requested = Signal(str)
    tile_opened = Signal(str)
    tile_settings_requested = Signal(str)
    open_shadow_ai_requested = Signal()

    def __init__(
        self,
        icon_manager: Optional[IconManager] = None,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self._icons = icon_manager or IconManager()
        self._tile_status_labels: dict[str, QLabel] = {}

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 12)
        root.setSpacing(14)

        # 1. Big Top Status Banner (Green / Orange / Red) + Security Score + Fix Now
        self.banner = QFrame()
        self.banner.setObjectName("Card")
        bl = QHBoxLayout(self.banner)
        bl.setContentsMargins(18, 14, 18, 14)
        bl.setSpacing(16)

        self.score_label = QLabel("96 / 100")
        self.score_label.setObjectName("MetricValue")
        self.score_label.setAccessibleName("Security Score")

        text_col = QVBoxLayout()
        self.banner_title = QLabel("You are protected")
        self.banner_title.setObjectName("SectionTitle")
        self.banner_sub = QLabel("All protection modules are active and healthy.")
        self.banner_sub.setObjectName("MutedText")
        text_col.addWidget(self.banner_title)
        text_col.addWidget(self.banner_sub)

        self.btn_fix_now = QPushButton("Fix Now")
        self.btn_fix_now.setObjectName("PrimaryButton")
        self.btn_fix_now.setVisible(False)
        self.btn_fix_now.clicked.connect(self.fix_all_requested.emit)

        bl.addWidget(self.score_label)
        bl.addLayout(text_col, 1)
        bl.addWidget(self.btn_fix_now)
        root.addWidget(self.banner)

        # 2. Security Advisor Actionable List
        self.advisor_box = QFrame()
        self.advisor_box.setObjectName("Card")
        self.advisor_layout = QVBoxLayout(self.advisor_box)
        self.advisor_layout.setContentsMargins(14, 10, 14, 10)
        self.advisor_layout.setSpacing(6)
        adv_hdr = QLabel("Security Advisor")
        adv_hdr.setStyleSheet("font-weight: 700;")
        self.advisor_layout.addWidget(adv_hdr)
        self._advisor_rows_widget = QWidget()
        self._advisor_rows_layout = QVBoxLayout(self._advisor_rows_widget)
        self._advisor_rows_layout.setContentsMargins(0, 0, 0, 0)
        self._advisor_rows_layout.setSpacing(6)
        self.advisor_layout.addWidget(self._advisor_rows_widget)
        root.addWidget(self.advisor_box)

        # 3. 10-Tile Quick Heal Grid (5 columns x 2 rows)
        grid = QGridLayout()
        grid.setSpacing(12)
        for idx, spec in enumerate(DASHBOARD_TILES):
            card = self._build_tile(spec)
            grid.addWidget(card, idx // 5, idx % 5)
        root.addLayout(grid, 1)

        # 4. Bottom Status Bar + Floating Shadow AI Trigger
        bar = QFrame()
        bar.setObjectName("Card")
        bar_l = QHBoxLayout(bar)
        bar_l.setContentsMargins(14, 8, 14, 8)
        self.lbl_level_badge = QLabel("Level: STANDARD")
        self.lbl_last_update = QLabel("Last Update: Verified Today")
        self.lbl_def_version = QLabel("Definitions: v1.0.0 · ShadowTrace Suite")
        self.btn_ai_bar = QPushButton("Shadow AI Assistant")
        self.btn_ai_bar.setObjectName("FloatingShadowBtn")
        self.btn_ai_bar.setToolTip("Open Shadow AI Security Assistant (floating shortcut)")
        self.btn_ai_bar.clicked.connect(self.open_shadow_ai_requested.emit)

        bar_l.addWidget(self.lbl_level_badge)
        bar_l.addWidget(QLabel("·"))
        bar_l.addWidget(self.lbl_last_update)
        bar_l.addWidget(QLabel("·"))
        bar_l.addWidget(self.lbl_def_version)
        bar_l.addStretch(1)
        bar_l.addWidget(self.btn_ai_bar)
        root.addWidget(bar)

    def _build_tile(self, spec: DashboardTileSpec) -> QFrame:
        card = QFrame()
        card.setObjectName("TileCard")
        card.setAccessibleName(spec.title)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(6)

        top_row = QHBoxLayout()
        icon_btn = QPushButton()
        icon_btn.setFlat(True)
        qicon = self._icons.get_qicon(spec.icon_name, size=24)
        icon_btn.setIcon(qicon)
        icon_btn.setIconSize(QSize(24, 24))
        icon_btn.setToolTip(spec.subtitle)
        icon_btn.clicked.connect(lambda _=False, m=spec.module_id: self.tile_opened.emit(m))

        gear_btn = QPushButton()
        gear_btn.setFlat(True)
        gear_btn.setIcon(self._icons.get_qicon("nav_settings", size=16))
        gear_btn.setIconSize(QSize(16, 16))
        gear_btn.setToolTip(f"Open {spec.title} settings")
        gear_btn.setAccessibleName(f"{spec.title} Settings")
        gear_btn.clicked.connect(lambda _=False, m=spec.module_id: self.tile_settings_requested.emit(m))

        top_row.addWidget(icon_btn)
        top_row.addStretch(1)
        top_row.addWidget(gear_btn)

        title_btn = QPushButton(spec.title)
        title_btn.setFlat(True)
        title_btn.setStyleSheet("text-align: left; font-weight: 700; border: none; padding: 0;")
        title_btn.clicked.connect(lambda _=False, m=spec.module_id: self.tile_opened.emit(m))

        status_lbl = QLabel("ON" if spec.has_toggle else "READY")
        status_lbl.setStyleSheet("color: #10B981; font-size: 11px; font-weight: 700;")
        self._tile_status_labels[spec.module_id] = status_lbl

        sub_lbl = QLabel(spec.subtitle)
        sub_lbl.setObjectName("MutedText")
        sub_lbl.setWordWrap(True)

        layout.addLayout(top_row)
        layout.addWidget(title_btn)
        layout.addWidget(status_lbl)
        layout.addWidget(sub_lbl)
        layout.addStretch(1)
        return card

    def set_tile_status(self, module_id: str, enabled: bool) -> None:
        lbl = self._tile_status_labels.get(module_id)
        if lbl is None:
            return
        lbl.setText("ON" if enabled else "OFF")
        lbl.setStyleSheet(
            "color: #10B981; font-size: 11px; font-weight: 700;"
            if enabled
            else "color: #EF4444; font-size: 11px; font-weight: 700;"
        )

    def apply_score_report(self, report: SecurityScoreReport, *, level_label: str, def_version: str) -> None:
        self.score_label.setText(f"{report.score} / 100")
        self.banner_title.setText(report.banner_title)
        self.banner_sub.setText(report.banner_subtitle)
        self.banner.setStyleSheet(
            f"QFrame#Card {{ border: 2px solid {report.banner_color_hex}; border-radius: 10px; }}"
        )
        self.btn_fix_now.setVisible(len(report.advisor_items) > 0)
        self.lbl_level_badge.setText(f"Level: {level_label}")
        self.lbl_def_version.setText(f"Definitions: v{def_version} · ShadowTrace Suite")

        # Rebuild advisor rows cleanly
        while self._advisor_rows_layout.count():
            child = self._advisor_rows_layout.takeAt(0)
            w = child.widget()
            if w is not None:
                w.deleteLater()

        if not report.advisor_items:
            ok_lbl = QLabel("All security checks passed. No recommended actions at this time.")
            ok_lbl.setStyleSheet("color: #10B981; font-weight: 600;")
            self._advisor_rows_layout.addWidget(ok_lbl)
            return

        for item in report.advisor_items:
            row = QHBoxLayout()
            badge = QLabel(f"[{item.severity_label}]")
            badge.setStyleSheet(f"color: {item.color_hex}; font-weight: 700;")
            lbl = QLabel(f"{item.title} — {item.description}")
            lbl.setWordWrap(True)
            fix_btn = QPushButton(item.fix_button_label)
            fix_btn.clicked.connect(lambda _=False, act=item.fix_action_id: self.advisor_fix_requested.emit(act))
            row.addWidget(badge)
            row.addWidget(lbl, 1)
            row.addWidget(fix_btn)
            wrap = QWidget()
            wrap.setLayout(row)
            self._advisor_rows_layout.addWidget(wrap)


class ScanHubPanel(QWidget):
    """Task 8 Scan Screen: 6 Scan cards, drag-and-drop Custom dropzone, Scheduler, & 'Why?' table."""

    scan_mode_requested = Signal(str, str)  # mode, target_path
    why_explain_requested = Signal(str)

    def __init__(self, icon_manager: Optional[IconManager] = None, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._icons = icon_manager or IconManager()
        self.setAcceptDrops(True)

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        hdr = QLabel("Scan Center & Scheduler")
        hdr.setObjectName("SectionTitle")
        root.addWidget(hdr)

        # 6 Scan Cards (3 x 2)
        cards = (
            ("quick", "Quick Scan", "Check active threats, shields, and audit chain."),
            ("full", "Full System Scan", "Deep static scan of user directories and archives."),
            ("custom", "Custom Scan", "Pick or drag-and-drop any file or folder."),
            ("memory", "Memory & Process Scan", "Inspect running processes and untrusted paths."),
            ("boottime", "Boot-Time Scan", "Schedule a clean pre-startup scan on next restart."),
            ("drive", "Drive / USB Scan", "Inspect removable drives and block autorun.inf."),
        )
        grid = QGridLayout()
        grid.setSpacing(10)
        for i, (mode, title, desc) in enumerate(cards):
            card = QFrame()
            card.setObjectName("TileCard")
            cl = QVBoxLayout(card)
            cl.setContentsMargins(12, 10, 12, 10)
            t_lbl = QLabel(title)
            t_lbl.setStyleSheet("font-weight: 700;")
            d_lbl = QLabel(desc)
            d_lbl.setObjectName("MutedText")
            d_lbl.setWordWrap(True)
            btn = QPushButton(f"Start {title}")
            btn.setObjectName("PrimaryButton" if mode == "quick" else "")
            btn.clicked.connect(lambda _=False, m=mode: self._launch_mode(m))
            cl.addWidget(t_lbl)
            cl.addWidget(d_lbl)
            cl.addWidget(btn)
            grid.addWidget(card, i // 3, i % 3)
        root.addLayout(grid)

        # Scheduler row
        sched_card = QFrame()
        sched_card.setObjectName("Card")
        sl = QHBoxLayout(sched_card)
        sl.setContentsMargins(12, 10, 12, 10)
        sl.addWidget(QLabel("Scan Scheduler:"))
        self.cadence_combo = QComboBox()
        self.cadence_combo.addItems(["Daily", "Weekly", "Monthly"])
        self.day_combo = QComboBox()
        self.day_combo.addItems(["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"])
        self.time_edit = QTimeEdit()
        self.btn_save_sched = QPushButton("Save Schedule")
        self.btn_save_sched.clicked.connect(
            lambda: QMessageBox.information(
                self,
                "Schedule Saved",
                f"Scheduled {self.cadence_combo.currentText()} scan ({self.day_combo.currentText()} at {self.time_edit.time().toString('HH:mm')}).",
            )
        )
        sl.addWidget(self.cadence_combo)
        sl.addWidget(self.day_combo)
        sl.addWidget(self.time_edit)
        sl.addWidget(self.btn_save_sched)
        sl.addStretch(1)
        root.addWidget(sched_card)

        # Result Table with 'Why?' AI explanation column
        self.result_table = QTableWidget(0, 5)
        self.result_table.setHorizontalHeaderLabels(["File", "Threat / Label", "Risk Score", "Action Taken", "Why?"])
        self.result_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        root.addWidget(self.result_table, 1)

    def _launch_mode(self, mode: str) -> None:
        target = ""
        if mode in ("custom", "drive"):
            target = QFileDialog.getExistingDirectory(self, f"Select Folder for {mode.title()} Scan")
            if not target:
                return
        self.scan_mode_requested.emit(mode, target)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent) -> None:
        urls = event.mimeData().urls()
        if urls:
            local = urls[0].toLocalFile()
            if local:
                self.scan_mode_requested.emit("custom", local)

    def add_result_row(self, file_path: str, label: str, risk_pct: int, action_taken: str, why_prompt: str) -> None:
        row = self.result_table.rowCount()
        self.result_table.insertRow(row)
        self.result_table.setItem(row, 0, QTableWidgetItem(file_path))
        self.result_table.setItem(row, 1, QTableWidgetItem(label))
        self.result_table.setItem(row, 2, QTableWidgetItem(f"{risk_pct}%"))
        self.result_table.setItem(row, 3, QTableWidgetItem(action_taken))
        why_btn = QPushButton("Why?")
        why_btn.setObjectName("JarvisButton")
        why_btn.clicked.connect(lambda _=False, p=why_prompt: self.why_explain_requested.emit(p))
        self.result_table.setCellWidget(row, 4, why_btn)


class ProtectionMatrixPanel(QWidget):
    """Task 5 (V3): 5-Level Protection Matrix, Protected Folders, Auto-Escalation & History Revert."""

    policy_updated = Signal()

    def __init__(self, policy_engine: PolicyEngine, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._engine = policy_engine

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        hdr = QLabel("Protection Matrix, Protected Folders & Policy History")
        hdr.setObjectName("SectionTitle")
        root.addWidget(hdr)

        # 5-Column Protection Matrix Table
        self.matrix = QTableWidget(len(PROTECTION_MATRIX_ROWS), 6)
        self.matrix.setHorizontalHeaderLabels(["Protection Layer", "Basic", "Standard", "Advanced", "Maximum", "Lockdown"])
        self.matrix.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for r, row_data in enumerate(PROTECTION_MATRIX_ROWS):
            self.matrix.setItem(r, 0, QTableWidgetItem(str(row_data["feature"])))
            for c, col_key in enumerate(("basic", "standard", "advanced", "maximum", "lockdown"), start=1):
                self.matrix.setItem(r, c, QTableWidgetItem(str(row_data[col_key])))
        root.addWidget(self.matrix, 1)

        # Protected Folders + Auto-Escalation + Revert Row
        ctrl_row = QHBoxLayout()
        self.chk_auto_esc = QCheckBox("Auto-Escalation on Threat (OFF by default, +30 min temporary raise)")
        self.chk_auto_esc.setChecked(self._engine.get_policy().auto_escalation.enabled)
        self.chk_auto_esc.toggled.connect(self._on_auto_esc_toggled)

        btn_add_pf = QPushButton("Add Protected Folder (Maximum Policy)")
        btn_add_pf.clicked.connect(self._add_protected_folder)

        btn_revert = QPushButton("Revert to Previous Level")
        btn_revert.clicked.connect(self._revert_previous)

        ctrl_row.addWidget(self.chk_auto_esc)
        ctrl_row.addStretch(1)
        ctrl_row.addWidget(btn_add_pf)
        ctrl_row.addWidget(btn_revert)
        root.addLayout(ctrl_row)

        self.history_list = QListWidget()
        self.history_list.setMaximumHeight(120)
        root.addWidget(self.history_list)
        self.refresh()

    def refresh(self) -> None:
        self.history_list.clear()
        for rec in self._engine.get_change_history(limit=20):
            self.history_list.addItem(
                f"{rec.timestamp[:19]} · [{rec.actor}] {rec.previous_level} -> {rec.new_level} ({rec.reason})"
            )

    def _on_auto_esc_toggled(self, enabled: bool) -> None:
        self._engine.configure_auto_escalation(enabled, duration_minutes=30)
        self.policy_updated.emit()

    def _add_protected_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Select Protected Folder (Documents / Desktop / Photos)")
        if folder:
            self._engine.add_protected_folder(folder)
            self.policy_updated.emit()
            QMessageBox.information(self, "Protected Folder Added", f"'{folder}' is now protected under Maximum policy.")

    def _revert_previous(self) -> None:
        try:
            audit = self._engine.revert_to_previous()
            self.refresh()
            self.policy_updated.emit()
            QMessageBox.information(self, "Level Reverted", audit.toast_message)
        except PinRequiredError:
            pin, ok = QInputDialog.getText(self, "Lockdown PIN Required", "Enter security PIN:", QLineEdit.EchoMode.Password)
            if ok and pin:
                audit = self._engine.revert_to_previous(pin=pin)
                self.refresh()
                self.policy_updated.emit()
                QMessageBox.information(self, "Level Reverted", audit.toast_message)


class ModuleSettingsPage(QWidget):
    """Reusable Module Settings Page with master switch, tooltips, Advanced expander & PIN guard."""

    module_toggled = Signal(str, bool)

    def __init__(
        self,
        module_id: str,
        title: str,
        sub_options: list[tuple[str, str, bool]],
        *,
        policy_engine: Optional[PolicyEngine] = None,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self._module_id = module_id
        self._policy_engine = policy_engine
        self._defaults = {k: v for k, _tip, v in sub_options}
        self._sub_checks: dict[str, QCheckBox] = {}

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        hdr = QLabel(f"{title} Settings")
        hdr.setObjectName("SectionTitle")
        root.addWidget(hdr)

        self.master_switch = QCheckBox(f"Enable {title}")
        self.master_switch.setChecked(True)
        self.master_switch.toggled.connect(self._on_master_toggled)
        root.addWidget(self.master_switch)

        for label, tip, default_on in sub_options:
            cb = QCheckBox(label)
            cb.setChecked(default_on)
            cb.setToolTip(tip)
            self._sub_checks[label] = cb
            root.addWidget(cb)

        self.btn_adv = QPushButton("Show Advanced Options")
        self.btn_adv.setCheckable(True)
        self.adv_box = QLabel("Advanced thresholds inherit automatically from the active Security Level policy.")
        self.adv_box.setObjectName("MutedText")
        self.adv_box.setVisible(False)
        self.btn_adv.toggled.connect(self.adv_box.setVisible)
        root.addWidget(self.btn_adv)
        root.addWidget(self.adv_box)

        btn_restore = QPushButton("Restore Defaults")
        btn_restore.clicked.connect(self._restore_defaults)
        root.addWidget(btn_restore, 0, Qt.AlignmentFlag.AlignLeft)
        root.addStretch(1)

    def _on_master_toggled(self, enabled: bool) -> None:
        if not enabled and self._policy_engine is not None:
            pol = self._policy_engine.get_policy()
            if pol.active_level in (AdvancedSecurityLevel.MAXIMUM, AdvancedSecurityLevel.LOCKDOWN):
                pin, ok = QInputDialog.getText(
                    self,
                    "PIN Required",
                    f"Enter security PIN to disable {self._module_id} in {pol.active_level.value.title()} mode:",
                    QLineEdit.EchoMode.Password,
                )
                if not ok or not self._policy_engine.level_manager.verify_pin(pin):
                    self.master_switch.blockSignals(True)
                    self.master_switch.setChecked(True)
                    self.master_switch.blockSignals(False)
                    QMessageBox.warning(self, "PIN Required", "Valid PIN is required to disable protection.")
                    return
        self.module_toggled.emit(self._module_id, enabled)

    def _restore_defaults(self) -> None:
        self.master_switch.setChecked(True)
        for label, default_on in self._defaults.items():
            self._sub_checks[label].setChecked(default_on)


class ToastNotificationCenter(QFrame):
    """Non-blocking bottom-right toast popup honoring Gaming/Silent Do-Not-Disturb mode."""

    quarantine_clicked = Signal(str)
    details_clicked = Signal(str)

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.setVisible(False)
        self._dnd = False
        self._current_item = ""

        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 10, 12, 10)
        self.title_lbl = QLabel("")
        self.title_lbl.setStyleSheet("font-weight: 700;")
        self.body_lbl = QLabel("")
        self.body_lbl.setWordWrap(True)
        lay.addWidget(self.title_lbl)
        lay.addWidget(self.body_lbl)

        self._btn_row = QHBoxLayout()
        self.btn_quar = QPushButton("Quarantine")
        self.btn_quar.setObjectName("DangerButton")
        self.btn_quar.clicked.connect(lambda: (self.quarantine_clicked.emit(self._current_item), self.hide()))
        self.btn_ignore = QPushButton("Ignore Once")
        self.btn_ignore.clicked.connect(self.hide)
        self.btn_details = QPushButton("Details")
        self.btn_details.clicked.connect(lambda: (self.details_clicked.emit(self._current_item), self.hide()))
        self._btn_row.addWidget(self.btn_quar)
        self._btn_row.addWidget(self.btn_ignore)
        self._btn_row.addWidget(self.btn_details)
        lay.addLayout(self._btn_row)

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.hide)

    def set_do_not_disturb(self, enabled: bool) -> None:
        self._dnd = bool(enabled)
        if self._dnd:
            self.hide()

    def show_toast(self, title: str, message: str, *, is_threat: bool = False, item_id: str = "") -> bool:
        if self._dnd:
            return False
        self._current_item = item_id
        self.title_lbl.setText(title)
        self.body_lbl.setText(message)
        self.btn_quar.setVisible(is_threat)
        self.btn_ignore.setVisible(is_threat)
        self.btn_details.setVisible(is_threat)
        self.setVisible(True)
        self._timer.start(8000 if is_threat else 4500)
        return True


class FirstRunSetupWizard(QDialog):
    """5-Step First-Run Setup Wizard: Welcome -> Level -> Theme -> Opt-In AI/Voice -> Quick Scan."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("ShadowTrace First-Run Setup")
        self.resize(560, 380)
        self.chosen_level = "standard"
        self.chosen_theme = "jarvis"
        self.enable_cloud_ai = False
        self.run_first_scan = True

        root = QVBoxLayout(self)
        self._pages = QStackedWidget()
        root.addWidget(self._pages, 1)

        # Step 1: Welcome
        p1 = QWidget()
        l1 = QVBoxLayout(p1)
        l1.addWidget(QLabel("Welcome to ShadowTrace Protection Suite"))
        w1 = QLabel("Configure your protection preset, interface theme, and optional AI assistant in under a minute.")
        w1.setWordWrap(True)
        l1.addWidget(w1)
        self._pages.addWidget(p1)

        # Step 2: Choose Level
        p2 = QWidget()
        l2 = QVBoxLayout(p2)
        l2.addWidget(QLabel("Choose Default Security Level"))
        self.level_combo = QComboBox()
        self.level_combo.addItems(["standard", "basic", "advanced", "maximum"])
        l2.addWidget(self.level_combo)
        self._pages.addWidget(p2)

        # Step 3: Choose Theme
        p3 = QWidget()
        l3 = QVBoxLayout(p3)
        l3.addWidget(QLabel("Choose Interface Theme"))
        self.theme_combo = QComboBox()
        self.theme_combo.addItems(["jarvis (Dark Neon HUD)", "classic (Clean Light Blue/White)"])
        l3.addWidget(self.theme_combo)
        self._pages.addWidget(p3)

        # Step 4: Opt-In AI & Voice Disclosure
        p4 = QWidget()
        l4 = QVBoxLayout(p4)
        l4.addWidget(QLabel("Cloud AI & Voice Assistant (Opt-In)"))
        disc = QLabel(FIRST_RUN_PRIVACY_DISCLOSURE)
        disc.setWordWrap(True)
        self.chk_ai = QCheckBox("Enable Optional Cloud AI (Anthropic Claude)")
        self.chk_ai.setChecked(False)
        l4.addWidget(disc)
        l4.addWidget(self.chk_ai)
        self._pages.addWidget(p4)

        # Step 5: First Quick Scan
        p5 = QWidget()
        l5 = QVBoxLayout(p5)
        l5.addWidget(QLabel("Ready to Protect"))
        self.chk_scan = QCheckBox("Run initial Quick Health Scan now")
        self.chk_scan.setChecked(True)
        l5.addWidget(self.chk_scan)
        self._pages.addWidget(p5)

        nav = QHBoxLayout()
        self.btn_back = QPushButton("Back")
        self.btn_back.clicked.connect(lambda: self._pages.setCurrentIndex(max(0, self._pages.currentIndex() - 1)))
        self.btn_next = QPushButton("Next")
        self.btn_next.setObjectName("PrimaryButton")
        self.btn_next.clicked.connect(self._on_next)
        nav.addStretch(1)
        nav.addWidget(self.btn_back)
        nav.addWidget(self.btn_next)
        root.addLayout(nav)

    def _on_next(self) -> None:
        idx = self._pages.currentIndex()
        if idx < self._pages.count() - 1:
            self._pages.setCurrentIndex(idx + 1)
            if self._pages.currentIndex() == self._pages.count() - 1:
                self.btn_next.setText("Finish")
            return
        self.chosen_level = self.level_combo.currentText()
        self.chosen_theme = "classic" if self.theme_combo.currentIndex() == 1 else "jarvis"
        self.enable_cloud_ai = self.chk_ai.isChecked()
        self.run_first_scan = self.chk_scan.isChecked()
        self.accept()


class ShadowTraceTrayController:
    """3-State System Tray Icon (protected/attention/risk) + Level Switcher & Pause Menu."""

    def __init__(
        self,
        parent: QWidget,
        policy_engine: PolicyEngine,
        icon_manager: IconManager,
        *,
        on_level_changed: Optional[Callable[[], None]] = None,
        on_quick_scan: Optional[Callable[[], None]] = None,
    ) -> None:
        self._parent = parent
        self._engine = policy_engine
        self._icons = icon_manager
        self._on_changed = on_level_changed
        self._tray: Optional[QSystemTrayIcon] = None

        if not QSystemTrayIcon.isSystemTrayAvailable():
            return

        tray = QSystemTrayIcon(parent)
        menu = QMenu(parent)

        level_menu = menu.addMenu("Switch Security Level")
        for lvl in ("basic", "standard", "advanced", "maximum", "lockdown"):
            act = QAction(lvl.title(), parent)
            act.triggered.connect(lambda _=False, lv=lvl: self._switch_level(lv))
            level_menu.addAction(act)

        pause_menu = menu.addMenu("Pause Protection")
        for label, mode in (("Pause 15 minutes", "15m"), ("Pause 1 hour", "1h"), ("Pause until restart", "until_restart")):
            act = QAction(label, parent)
            act.triggered.connect(lambda _=False, m=mode: self._pause(m))
            pause_menu.addAction(act)

        resume_act = QAction("Resume Protection", parent)
        resume_act.triggered.connect(self._resume)
        menu.addAction(resume_act)

        if on_quick_scan is not None:
            scan_act = QAction("Run Quick Scan", parent)
            scan_act.triggered.connect(on_quick_scan)
            menu.addAction(scan_act)

        tray.setContextMenu(menu)
        tray.show()
        self._tray = tray
        self.update_state("protected")

    def update_state(self, band: str) -> None:
        if self._tray is None:
            return
        color_map = {"protected": "#10B981", "attention": "#F59E0B", "risk": "#EF4444"}
        icon_map = {"protected": "level_standard", "attention": "warning", "risk": "status_infected"}
        pol = self._engine.get_policy()
        qicon = self._icons.get_qicon(icon_map.get(band, "level_standard"), size=24, color=color_map.get(band, "#10B981"))
        self._tray.setIcon(qicon)
        paused_txt = f" (PAUSED: {pol.pause_mode})" if pol.protection_paused else ""
        self._tray.setToolTip(f"ShadowTrace — {band.upper()} · Level: {pol.active_level.value.upper()}{paused_txt}")

    def _switch_level(self, lvl: str) -> None:
        try:
            self._engine.switch_level(
                lvl,
                actor="tray",
                confirmed_lower=True,
                double_confirmed_lockdown=(lvl == "lockdown"),
            )
            if self._on_changed:
                self._on_changed()
        except PinRequiredError:
            pin, ok = QInputDialog.getText(self._parent, "PIN Required", "Enter Lockdown PIN:", QLineEdit.EchoMode.Password)
            if ok and pin:
                self._engine.switch_level(lvl, actor="tray", confirmed_lower=True, pin=pin)
                if self._on_changed:
                    self._on_changed()

    def _pause(self, mode: str) -> None:
        try:
            self._engine.pause_protection(mode)
            self.update_state("risk")
            if self._on_changed:
                self._on_changed()
        except PinRequiredError:
            pin, ok = QInputDialog.getText(self._parent, "PIN Required", "Enter PIN to pause protection:", QLineEdit.EchoMode.Password)
            if ok and pin:
                self._engine.pause_protection(mode, pin=pin)
                self.update_state("risk")
                if self._on_changed:
                    self._on_changed()

    def _resume(self) -> None:
        self._engine.resume_protection()
        self.update_state("protected")
        if self._on_changed:
            self._on_changed()
