"""Lightweight 30-FPS capped Jarvis HUD Arc-Reactor / Shield Orb widget (PySide6==6.7.2).

Performance & stability guarantees (Rule B & C):
- Strictly caps redraws to 30 FPS (33 ms QTimer interval).
- Automatically pauses the QTimer when hidden or minimized to zero idle CPU use.
- Supports `animations_enabled=False` for Safe Mode static rendering.
"""

from __future__ import annotations

import math
from enum import Enum
from typing import Optional

from PySide6.QtCore import QEvent, QPointF, QRectF, Qt, QTimer
from PySide6.QtGui import (
    QBrush,
    QColor,
    QFont,
    QHideEvent,
    QPainter,
    QPaintEvent,
    QPen,
    QRadialGradient,
    QShowEvent,
)
from PySide6.QtWidgets import QWidget


class HudState(str, Enum):
    """Visual state of the Jarvis Shield Orb."""

    PROTECTED = "protected"
    SCANNING = "scanning"
    THINKING = "thinking"
    ATTENTION = "attention"
    CRITICAL = "critical"


_STATE_COLORS: dict[HudState, tuple[str, str, str]] = {
    HudState.PROTECTED: ("#10B981", "#34D399", "SHIELD ACTIVE"),
    HudState.SCANNING: ("#06B6D4", "#22D3EE", "SCANNING"),
    HudState.THINKING: ("#38BDF8", "#67E8F9", "JARVIS AI"),
    HudState.ATTENTION: ("#F59E0B", "#FBBF24", "ATTENTION"),
    HudState.CRITICAL: ("#EF4444", "#F87171", "THREAT ALERT"),
}


class JarvisHudWidget(QWidget):
    """Concentric animated Jarvis HUD ring that pauses automatically when minimized."""

    MAX_FPS = 30
    TIMER_INTERVAL_MS = int(1000 / MAX_FPS)  # 33 ms

    def __init__(
        self,
        parent: Optional[QWidget] = None,
        *,
        animations_enabled: bool = True,
    ) -> None:
        super().__init__(parent)
        self.setMinimumSize(170, 170)
        self.setMaximumSize(220, 220)

        self._state = HudState.PROTECTED
        self._animations_enabled = animations_enabled
        self._paused_for_window = False
        self._outer_angle = 0.0
        self._inner_angle = 0.0
        self._pulse_phase = 0.0
        self._subtitle = "4/4 Shields"

        self._timer = QTimer(self)
        self._timer.setInterval(self.TIMER_INTERVAL_MS)
        self._timer.timeout.connect(self._advance_frame)
        if self._animations_enabled:
            self._timer.start()

    def set_hud_state(self, state: HudState, subtitle: Optional[str] = None) -> None:
        """Update visual HUD state and optional short status subtitle."""
        self._state = state
        if subtitle is not None:
            self._subtitle = subtitle
        self.update()

    def set_animations_enabled(self, enabled: bool) -> None:
        """Toggle animations cleanly (disabled automatically in Safe Mode)."""
        self._animations_enabled = enabled
        if enabled and not self._paused_for_window and self.isVisible():
            if not self._timer.isActive():
                self._timer.start()
        else:
            self._timer.stop()
        self.update()

    def set_window_minimized(self, minimized: bool) -> None:
        """Pause rendering loop when parent window is minimized (Rule B)."""
        self._paused_for_window = minimized
        if minimized:
            self._timer.stop()
        elif self._animations_enabled and self.isVisible():
            if not self._timer.isActive():
                self._timer.start()

    def shutdown(self) -> None:
        """Stop timer cleanly before widget destruction."""
        self._timer.stop()

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        if self._animations_enabled and not self._paused_for_window:
            self._timer.start()

    def hideEvent(self, event: QHideEvent) -> None:
        self._timer.stop()
        super().hideEvent(event)

    def changeEvent(self, event: QEvent) -> None:
        if event.type() == QEvent.Type.WindowStateChange:
            minimized = bool(self.windowState() & Qt.WindowState.WindowMinimized)
            self.set_window_minimized(minimized)
        super().changeEvent(event)

    def _advance_frame(self) -> None:
        speed = 3.2 if self._state in (HudState.SCANNING, HudState.THINKING) else 1.1
        self._outer_angle = (self._outer_angle + speed) % 360.0
        self._inner_angle = (self._inner_angle - speed * 1.4) % 360.0
        self._pulse_phase = (self._pulse_phase + 0.08) % (math.tau)
        self.update()

    def paintEvent(self, _event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        primary_hex, glow_hex, label = _STATE_COLORS[self._state]
        primary = QColor(primary_hex)
        glow = QColor(glow_hex)

        w = self.width()
        h = self.height()
        side = min(w, h)
        cx, cy = w / 2.0, h / 2.0
        radius = side * 0.42

        # Soft core radial glow
        pulse = 0.08 * math.sin(self._pulse_phase) if self._animations_enabled else 0.0
        grad = QRadialGradient(QPointF(cx, cy), radius * (1.05 + pulse))
        core_alpha = 72 if self._state in (HudState.SCANNING, HudState.THINKING) else 48
        glow_start = QColor(primary)
        glow_start.setAlpha(core_alpha)
        glow_end = QColor(primary)
        glow_end.setAlpha(0)
        grad.setColorAt(0.0, glow_start)
        grad.setColorAt(1.0, glow_end)
        painter.setBrush(QBrush(grad))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawEllipse(QPointF(cx, cy), radius * 1.05, radius * 1.05)

        # Static thin reference ring
        track_pen = QPen(QColor("#1F2937"), 2.0)
        painter.setPen(track_pen)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        outer_rect = QRectF(cx - radius, cy - radius, radius * 2.0, radius * 2.0)
        painter.drawEllipse(outer_rect)

        # Outer rotating segmented Jarvis arcs (1/16 degree units in Qt)
        outer_pen = QPen(primary, 3.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        painter.setPen(outer_pen)
        for offset in (0.0, 120.0, 240.0):
            start_deg = self._outer_angle + offset
            painter.drawArc(outer_rect, int(start_deg * 16), int(74 * 16))

        # Inner counter-rotating telemetry ring
        inner_r = radius * 0.76
        inner_rect = QRectF(cx - inner_r, cy - inner_r, inner_r * 2.0, inner_r * 2.0)
        inner_pen = QPen(glow, 2.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        painter.setPen(inner_pen)
        for offset in (30.0, 210.0):
            start_deg = self._inner_angle + offset
            painter.drawArc(inner_rect, int(start_deg * 16), int(115 * 16))

        # Center status text
        painter.setPen(QColor("#F9FAFB"))
        title_font = QFont(self.font())
        title_font.setPointSize(9)
        title_font.setBold(True)
        painter.setFont(title_font)
        painter.drawText(
            QRectF(cx - inner_r, cy - 16, inner_r * 2.0, 18),
            Qt.AlignmentFlag.AlignCenter,
            label,
        )

        painter.setPen(QColor("#9CA3AF"))
        sub_font = QFont(self.font())
        sub_font.setPointSize(8)
        painter.setFont(sub_font)
        painter.drawText(
            QRectF(cx - inner_r, cy + 2, inner_r * 2.0, 16),
            Qt.AlignmentFlag.AlignCenter,
            self._subtitle,
        )
        painter.end()
