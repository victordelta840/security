"""Task 7: Claude AI Settings, Opt-In Disclosure, OS Keychain Key Entry, and Action Confirmations (PySide6==6.7.2)."""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from ..llm_assistant import (
    FIRST_RUN_PRIVACY_DISCLOSURE,
    ApiKeyStore,
    LLMConfig,
    LLMConfigManager,
    PendingToolAction,
)


def confirm_shadow_tool_action(parent: Optional[QWidget], action: PendingToolAction) -> bool:
    """Show a visible confirmation prompt before Shadow executes any state-changing tool."""
    reply = QMessageBox.question(
        parent,
        "Confirm Shadow AI Action",
        f"{action.confirmation_prompt}\n\n"
        f"Tool: {action.tool_name}\n"
        "Shadow never deletes files permanently and only executes actions you approve.",
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No,
    )
    return reply == QMessageBox.StandardButton.Yes


class LLMSettingsPanel(QWidget):
    """Settings view for Opt-In Claude AI, OS keychain API key, model tier, and monthly cap."""

    settings_updated = Signal(object)  # LLMConfig

    def __init__(
        self,
        config: LLMConfig,
        config_manager: LLMConfigManager,
        key_store: Optional[ApiKeyStore] = None,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self._cfg = config
        self._mgr = config_manager
        self._keys = key_store or ApiKeyStore()

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 20)
        root.setSpacing(14)

        hdr = QLabel("Shadow AI Assistant Settings (Claude API)")
        hdr.setObjectName("SectionTitle")
        root.addWidget(hdr)

        # First-run privacy disclosure card
        disc_card = QFrame()
        disc_card.setObjectName("Card")
        dl = QVBoxLayout(disc_card)
        dl.setContentsMargins(16, 14, 16, 14)
        disc_title = QLabel("Privacy Disclosure (Opt-In Cloud AI)")
        disc_title.setStyleSheet("font-size: 14px; font-weight: 700; color: #22D3EE;")
        disc_text = QLabel(FIRST_RUN_PRIVACY_DISCLOSURE)
        disc_text.setObjectName("MutedText")
        disc_text.setWordWrap(True)
        dl.addWidget(disc_title)
        dl.addWidget(disc_text)
        root.addWidget(disc_card)

        # Mode & Model Card
        mode_card = QFrame()
        mode_card.setObjectName("Card")
        ml = QVBoxLayout(mode_card)
        ml.setContentsMargins(16, 14, 16, 14)
        ml.setSpacing(10)

        self.mode_indicator = QLabel("")
        self.mode_indicator.setStyleSheet("font-weight: 700;")
        ml.addWidget(self.mode_indicator)

        self.chk_cloud = QCheckBox("Enable Cloud AI (Opt-In Anthropic Claude)")
        self.chk_cloud.setChecked(self._cfg.cloud_ai_enabled)
        self.chk_cloud.toggled.connect(self._save_controls)

        self.chk_local_only = QCheckBox("Local Only Mode (Always use offline fallback)")
        self.chk_local_only.setChecked(self._cfg.local_only_mode)
        self.chk_local_only.toggled.connect(self._save_controls)

        ml.addWidget(self.chk_cloud)
        ml.addWidget(self.chk_local_only)

        model_row = QHBoxLayout()
        model_row.addWidget(QLabel("Active Model Tier:"))
        self.model_tier_combo = QComboBox()
        self.model_tier_combo.addItems(["fast (Quick Replies)", "strong (Detailed File Analysis)"])
        self.model_tier_combo.setCurrentIndex(1 if self._cfg.active_model_tier == "strong" else 0)
        self.model_tier_combo.currentIndexChanged.connect(self._save_controls)
        model_row.addWidget(self.model_tier_combo, 1)
        ml.addLayout(model_row)

        cap_row = QHBoxLayout()
        cap_row.addWidget(QLabel("Monthly Cost Cap (USD):"))
        self.cap_spin = QDoubleSpinBox()
        self.cap_spin.setRange(0.0, 500.0)
        self.cap_spin.setSingleStep(1.0)
        self.cap_spin.setValue(self._cfg.monthly_cost_cap_usd)
        self.cap_spin.valueChanged.connect(self._save_controls)
        cap_row.addWidget(self.cap_spin)
        cap_row.addStretch(1)
        ml.addLayout(cap_row)
        root.addWidget(mode_card)

        # OS Keychain API Key Card
        key_card = QFrame()
        key_card.setObjectName("Card")
        kl = QVBoxLayout(key_card)
        kl.setContentsMargins(16, 14, 16, 14)
        kl.setSpacing(10)

        kl_title = QLabel("Anthropic API Key (Stored in OS Keychain or ANTHROPIC_API_KEY)")
        kl_title.setStyleSheet("font-size: 14px; font-weight: 700; color: #F9FAFB;")
        kl.addWidget(kl_title)

        self.key_status = QLabel("")
        self.key_status.setObjectName("MutedText")
        kl.addWidget(self.key_status)

        key_row = QHBoxLayout()
        self.key_input = QLineEdit()
        self.key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.key_input.setPlaceholderText("Enter Anthropic API key (stored in OS keychain, never logged)...")
        self.btn_save_key = QPushButton("Save API Key")
        self.btn_save_key.setObjectName("PrimaryButton")
        self.btn_save_key.clicked.connect(self._on_save_key)
        self.btn_test_conn = QPushButton("Test Connection")
        self.btn_test_conn.setObjectName("JarvisButton")
        self.btn_test_conn.clicked.connect(self._on_test_connection)
        key_row.addWidget(self.key_input, 1)
        key_row.addWidget(self.btn_save_key)
        key_row.addWidget(self.btn_test_conn)
        kl.addLayout(key_row)
        root.addWidget(key_card)
        root.addStretch(1)

        self._refresh_badges()

    def _refresh_badges(self) -> None:
        key, source = self._keys.get_api_key()
        self.key_status.setText(
            f"Credential status: {self._keys.mask_key(key)} (source: {source})"
        )
        online = self._cfg.cloud_ai_enabled and not self._cfg.local_only_mode and bool(key)
        if online:
            self.mode_indicator.setText(f"Mode: ONLINE AI ({self._cfg.selected_model()})")
            self.mode_indicator.setStyleSheet("color: #10B981; font-weight: 700;")
        else:
            self.mode_indicator.setText("Mode: OFFLINE / LOCAL-ONLY FALLBACK")
            self.mode_indicator.setStyleSheet("color: #F59E0B; font-weight: 700;")

    def _save_controls(self) -> None:
        self._cfg.cloud_ai_enabled = self.chk_cloud.isChecked()
        self._cfg.local_only_mode = self.chk_local_only.isChecked()
        self._cfg.consent_acknowledged = self._cfg.consent_acknowledged or self._cfg.cloud_ai_enabled
        self._cfg.active_model_tier = "strong" if self.model_tier_combo.currentIndex() == 1 else "fast"
        self._cfg.monthly_cost_cap_usd = float(self.cap_spin.value())
        self._mgr.save(self._cfg)
        self._refresh_badges()
        self.settings_updated.emit(self._cfg)

    def _on_save_key(self) -> None:
        raw = self.key_input.text().strip()
        self.key_input.clear()
        if not raw:
            QMessageBox.information(self, "API Key", "Enter a valid API key before saving.")
            return
        try:
            self._keys.save_api_key(raw)
            QMessageBox.information(self, "Saved Securely", "API key saved in your OS keychain.")
        except (ValueError, RuntimeError, OSError) as exc:
            QMessageBox.warning(self, "Keychain Notice", str(exc))
        self._refresh_badges()

    def _on_test_connection(self) -> None:
        res = self._keys.test_connection(model_name=self._cfg.selected_model())
        if res.ok:
            QMessageBox.information(self, "Connection Successful", res.message)
        else:
            QMessageBox.warning(self, "Connection Check", res.message)
        self._refresh_badges()
