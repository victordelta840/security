"""Task 5 (Upgraded): Quick Heal 5-Level Security Screen with Vector Icons (PySide6==6.7.2).

Features:
- 5 horizontal level cards (Basic, Standard, Advanced, Maximum, Lockdown) with
  bundled Lucide-style SVG icons via `IconManager`, level color theme + accessible
  text/icon labels, 5-bar performance & protection meters, and neon active border.
- Live 'What changes?' comparison panel before applying.
- Gaming / Silent Profile toggle (works with any level).
- Custom toggle section (unsupported engine hooks cleanly disabled with tooltip).
- Double confirmation for Lockdown, lowering confirmation, salted PIN dialog,
  instant toast notification, and voice announcement signal.
"""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from ..assets import IconManager
from ..security.advanced_levels import (
    ADVANCED_LEVEL_PRESETS,
    ENGINE_CAPABILITIES,
    AdvancedSecurityLevel,
    AdvancedSecurityLevelManager,
    DoubleConfirmationRequiredError,
    LevelPresetSpec,
    LoweringConfirmationRequiredError,
    PinRequiredError,
    SecurityLevelError,
)


def _meter_bars(count: int, total: int, color_hex: str) -> QLabel:
    filled = "█" * count
    empty = "░" * max(0, total - count)
    lbl = QLabel(f"<span style='color:{color_hex};'>{filled}</span><span style='color:#374151;'>{empty}</span>")
    lbl.setTextFormat(Qt.TextFormat.RichText)
    return lbl


class SecurityLevelPanel(QWidget):
    """Quick Heal–style 5-level security selector with 'What changes?' preview and Custom mode."""

    level_changed = Signal(str, str, str)  # level_value, toast_message, voice_announcement

    def __init__(
        self,
        level_manager: AdvancedSecurityLevelManager,
        icon_manager: Optional[IconManager] = None,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self._mgr = level_manager
        self._icons = icon_manager or IconManager()
        self._selected_preview: AdvancedSecurityLevel = level_manager.get_active_settings().active_level
        if self._selected_preview == AdvancedSecurityLevel.CUSTOM:
            self._selected_preview = AdvancedSecurityLevel.STANDARD

        outer = QVBoxLayout(self)
        outer.setContentsMargins(20, 20, 20, 20)
        outer.setSpacing(14)

        # Header row with active badge + Gaming/Silent mode + Reset to Recommended
        hdr_row = QHBoxLayout()
        title_col = QVBoxLayout()
        title = QLabel("Security Levels & Protection Presets")
        title.setObjectName("SectionTitle")
        self.active_badge = QLabel("Active: STANDARD")
        self.active_badge.setObjectName("MutedText")
        title_col.addWidget(title)
        title_col.addWidget(self.active_badge)

        self.gaming_toggle = QCheckBox("Gaming / Silent Profile")
        self.gaming_toggle.setToolTip(self._icons.get_spec("gaming_mode").tooltip)
        self.gaming_toggle.toggled.connect(self._on_gaming_toggled)

        self.btn_reset = QPushButton("Reset to Recommended")
        self.btn_reset.clicked.connect(self._on_reset_recommended)

        hdr_row.addLayout(title_col, 1)
        hdr_row.addWidget(self.gaming_toggle)
        hdr_row.addWidget(self.btn_reset)
        outer.addLayout(hdr_row)

        # Toast label (hidden until a level change succeeds)
        self.toast_label = QLabel("")
        self.toast_label.setVisible(False)
        self.toast_label.setStyleSheet(
            "background-color: #064E3B; color: #ECFDF5; border: 1px solid #10B981; "
            "border-radius: 6px; padding: 8px 12px; font-weight: 600;"
        )
        outer.addWidget(self.toast_label)

        # Horizontal 5-card strip
        cards_row = QHBoxLayout()
        cards_row.setSpacing(10)
        self._cards: dict[AdvancedSecurityLevel, QFrame] = {}

        for lvl in (
            AdvancedSecurityLevel.BASIC,
            AdvancedSecurityLevel.STANDARD,
            AdvancedSecurityLevel.ADVANCED,
            AdvancedSecurityLevel.MAXIMUM,
            AdvancedSecurityLevel.LOCKDOWN,
        ):
            spec = ADVANCED_LEVEL_PRESETS[lvl]
            card = self._build_level_card(spec)
            self._cards[lvl] = card
            cards_row.addWidget(card, 1)

        outer.addLayout(cards_row)

        # "What changes?" comparison panel + Apply button
        diff_card = QFrame()
        diff_card.setObjectName("Card")
        dl = QVBoxLayout(diff_card)
        dl.setContentsMargins(16, 14, 16, 14)
        dl.setSpacing(8)

        diff_hdr_row = QHBoxLayout()
        self.diff_title = QLabel("What changes?")
        self.diff_title.setStyleSheet("font-size: 14px; font-weight: 700; color: #F9FAFB;")
        self.btn_apply = QPushButton("Apply Selected Level")
        self.btn_apply.setObjectName("PrimaryButton")
        self.btn_apply.clicked.connect(self._apply_selected_level)
        diff_hdr_row.addWidget(self.diff_title, 1)
        diff_hdr_row.addWidget(self.btn_apply)
        dl.addLayout(diff_hdr_row)

        self.diff_body = QLabel("Select any level card above to preview changes before applying.")
        self.diff_body.setObjectName("MutedText")
        self.diff_body.setWordWrap(True)
        dl.addWidget(self.diff_body)
        outer.addWidget(diff_card)

        # Custom individual toggles (with honest engine capability tooltips)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        custom_wrap = QWidget()
        custom_grid = QGridLayout(custom_wrap)
        custom_grid.setSpacing(8)
        self._custom_checks: dict[str, QCheckBox] = {}

        toggle_defs = [
            ("signature_scan", "Signature Scan", "signature"),
            ("heuristic_scan", "Heuristic Scan", "heuristic"),
            ("aggressive_heuristics", "Aggressive Heuristics", "heuristic"),
            ("deep_learning", "Deep Learning Classifier", "deep_learning"),
            ("downloads_monitor", "Downloads Monitor", "downloads"),
            ("real_time_create_modify", "Scan Create/Modify", "real_time"),
            ("auto_quarantine_enabled", "Auto-Quarantine", "auto_quarantine"),
            ("behavior_monitor", "Behavior Monitor", "behavior_monitor"),
            ("usb_monitor", "USB Drive Monitor", "usb"),
            ("email_monitor", "Email Attachment Scan", "email"),
            ("block_unsigned_exec", "Block Unsigned Executables", "warning"),
        ]
        for idx, (key, label, icon_key) in enumerate(toggle_defs):
            supported, cap_note = ENGINE_CAPABILITIES.get(key, (True, ""))
            cb = QCheckBox(label if supported else f"{label} (Not available)")
            cb.setIcon(self._icons.get_qicon(icon_key, color="#9CA3AF", size=16))
            cb.setToolTip(cap_note or self._icons.get_spec(icon_key).tooltip)
            cb.setAccessibleName(label)
            cb.setEnabled(supported)
            cb.toggled.connect(lambda checked, k=key: self._on_custom_toggle(k, checked))
            self._custom_checks[key] = cb
            custom_grid.addWidget(cb, idx // 3, idx % 3)

        scroll.setWidget(custom_wrap)
        outer.addWidget(scroll, 1)

        self.refresh_from_manager()

    def _build_level_card(self, spec: LevelPresetSpec) -> QFrame:
        card = QFrame()
        card.setObjectName("Card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(6)

        top = QHBoxLayout()
        icon_btn = QPushButton()
        icon_btn.setFlat(True)
        icon_btn.setIcon(self._icons.get_qicon(spec.icon_name, color=spec.color_hex, size=24))
        icon_btn.setToolTip(self._icons.get_spec(spec.icon_name).tooltip)
        icon_btn.setAccessibleName(spec.name)
        name_lbl = QLabel(f"{spec.name}")
        name_lbl.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {spec.color_hex};")
        top.addWidget(icon_btn)
        top.addWidget(name_lbl, 1)
        layout.addLayout(top)

        desc = QLabel(spec.one_liner)
        desc.setObjectName("MutedText")
        desc.setWordWrap(True)
        layout.addWidget(desc)

        for bullet in spec.bullets[:4]:
            b = QLabel(f"• {bullet}")
            b.setStyleSheet("font-size: 11px; color: #D1D5DB;")
            b.setWordWrap(True)
            layout.addWidget(b)

        if spec.warning_banner:
            warn = QLabel(f"⚠ {spec.warning_banner}")
            warn.setStyleSheet("font-size: 11px; color: #FBBF24; font-weight: 600;")
            warn.setWordWrap(True)
            layout.addWidget(warn)

        layout.addStretch(1)

        perf_row = QHBoxLayout()
        perf_row.addWidget(QLabel("Impact:"))
        perf_row.addWidget(_meter_bars(spec.performance_impact, 5, spec.color_hex))
        layout.addLayout(perf_row)

        str_row = QHBoxLayout()
        str_row.addWidget(QLabel("Shield:"))
        str_row.addWidget(_meter_bars(spec.protection_strength, 5, spec.color_hex))
        layout.addLayout(str_row)

        pick_btn = QPushButton(f"Select {spec.name}")
        pick_btn.clicked.connect(lambda _c=False, l=spec.level: self._select_preview(l))
        layout.addWidget(pick_btn)
        return card

    def refresh_from_manager(self) -> None:
        snap = self._mgr.get_active_settings()
        self.active_badge.setText(
            f"Active Level: {snap.active_level.value.upper()}"
            + (" · Gaming/Silent ON" if snap.gaming_silent_mode else "")
        )
        self.gaming_toggle.blockSignals(True)
        self.gaming_toggle.setChecked(snap.gaming_silent_mode)
        self.gaming_toggle.blockSignals(False)

        sdict = snap.settings.to_dict()
        for key, cb in self._custom_checks.items():
            cb.blockSignals(True)
            cb.setChecked(bool(sdict.get(key, False)))
            cb.blockSignals(False)

        for lvl, card in self._cards.items():
            spec = ADVANCED_LEVEL_PRESETS[lvl]
            is_active = lvl == snap.active_level
            is_preview = lvl == self._selected_preview
            if is_active:
                card.setStyleSheet(
                    f"QFrame#Card {{ background-color: #111827; border: 2px solid {spec.color_hex}; border-radius: 10px; }}"
                )
            elif is_preview:
                card.setStyleSheet(
                    f"QFrame#Card {{ background-color: #111827; border: 1px dashed {spec.color_hex}; border-radius: 10px; }}"
                )
            else:
                card.setStyleSheet(
                    "QFrame#Card { background-color: #111827; border: 1px solid #1F2937; border-radius: 10px; }"
                )
        self._update_diff_preview()

    def _select_preview(self, level: AdvancedSecurityLevel) -> None:
        self._selected_preview = level
        self.refresh_from_manager()

    def _update_diff_preview(self) -> None:
        changes = self._mgr.preview_changes(self._selected_preview)
        spec = ADVANCED_LEVEL_PRESETS[self._selected_preview]
        self.diff_title.setText(f"What changes if you switch to {spec.name}?")
        if not changes:
            self.diff_body.setText(f"Already using {spec.name} settings (no changes).")
        else:
            lines = [f"• {c['setting']}: {c['before']} -> {c['after']}" for c in changes[:8]]
            self.diff_body.setText("\n".join(lines))

    def _prompt_pin(self) -> Optional[str]:
        pin, ok = QInputDialog.getText(
            self,
            "Lockdown PIN Required",
            "Enter your ShadowTrace Lockdown PIN:",
            QLineEdit.EchoMode.Password,
        )
        return pin if ok else None

    def _apply_selected_level(self) -> None:
        target = self._selected_preview
        confirmed_lower = False
        double_confirm = False
        pin: Optional[str] = None

        try:
            audit = self._mgr.set_level(target)
        except DoubleConfirmationRequiredError:
            r1 = QMessageBox.warning(
                self,
                "Confirm Lockdown (Step 1 of 2)",
                "Lockdown activates maximum sensitivity, auto-quarantine at risk >= 60, and PIN-locked settings. Continue?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if r1 != QMessageBox.StandardButton.Yes:
                return
            r2 = QMessageBox.warning(
                self,
                "Final Confirmation (Step 2 of 2)",
                "Are you sure you want to activate Lockdown mode now?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if r2 != QMessageBox.StandardButton.Yes:
                return
            double_confirm = True
            audit = self._mgr.set_level(target, double_confirmed_lockdown=double_confirm)
        except LoweringConfirmationRequiredError as exc:
            r = QMessageBox.question(
                self,
                "Confirm Lowering Protection",
                f"{exc.user_message}\n\nProceed?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if r != QMessageBox.StandardButton.Yes:
                return
            confirmed_lower = True
            audit = self._mgr.set_level(target, confirmed_lower=confirmed_lower)
        except PinRequiredError:
            pin = self._prompt_pin()
            if not pin:
                return
            try:
                audit = self._mgr.set_level(target, confirmed_lower=True, pin=pin)
            except SecurityLevelError as inner:
                QMessageBox.warning(self, "PIN Verification Failed", inner.user_message)
                return
        except SecurityLevelError as exc:
            QMessageBox.warning(self, "Level Switch Failed", exc.user_message)
            return

        self.toast_label.setText(audit.toast_message)
        self.toast_label.setVisible(True)
        self.refresh_from_manager()
        self.level_changed.emit(audit.active_level.value, audit.toast_message, audit.voice_announcement)

    def _on_gaming_toggled(self, checked: bool) -> None:
        try:
            self._mgr.set_gaming_silent_mode(checked)
            self.refresh_from_manager()
        except SecurityLevelError as exc:
            QMessageBox.warning(self, "Gaming Mode Notice", exc.user_message)

    def _on_reset_recommended(self) -> None:
        try:
            audit = self._mgr.reset_to_recommended()
        except PinRequiredError:
            pin = self._prompt_pin()
            if not pin:
                return
            try:
                audit = self._mgr.reset_to_recommended(pin=pin)
            except SecurityLevelError as inner:
                QMessageBox.warning(self, "PIN Verification Failed", inner.user_message)
                return
        except SecurityLevelError as exc:
            QMessageBox.warning(self, "Reset Failed", exc.user_message)
            return
        self.toast_label.setText(audit.toast_message)
        self.toast_label.setVisible(True)
        self.refresh_from_manager()
        self.level_changed.emit(audit.active_level.value, audit.toast_message, audit.voice_announcement)

    def _on_custom_toggle(self, key: str, checked: bool) -> None:
        try:
            audit = self._mgr.update_custom_setting(key, checked)
            self.toast_label.setText(audit.toast_message)
            self.toast_label.setVisible(True)
            self.refresh_from_manager()
        except PinRequiredError:
            pin = self._prompt_pin()
            if not pin:
                self.refresh_from_manager()
                return
            try:
                self._mgr.update_custom_setting(key, checked, pin=pin)
                self.refresh_from_manager()
            except SecurityLevelError as inner:
                QMessageBox.warning(self, "PIN Verification Failed", inner.user_message)
                self.refresh_from_manager()
        except SecurityLevelError as exc:
            QMessageBox.warning(self, "Setting Unavailable", exc.user_message)
            self.refresh_from_manager()
