"""Centralized single-family Lucide-style SVG icon manager (Task 5).

Guarantees:
- Consistent monochrome vector SVG set (24x24 viewBox, stroke='currentColor').
- Recolors cleanly for dark mode, level accents, and high-contrast accessibility mode.
- Enforces consistent size grid (16, 24, 32 px).
- Every icon carries an accessible screen-reader name and tooltip.
- Missing icon names fall back cleanly to `fallback_default` (never crashes).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from ..packaging.runtime_paths import resource_path

logger = logging.getLogger("shadowtrace.assets.icons")

VALID_ICON_SIZES = (16, 24, 32)
ICONS_DIR = resource_path("shadowtrace_suite/assets/icons")

_INLINE_FALLBACK_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" '
    'fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" '
    'stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>'
)


@dataclass(frozen=True, slots=True)
class IconSpec:
    """Metadata for a single vector icon including accessibility labels."""

    name: str
    filename: str
    accessible_name: str
    tooltip: str


ICON_REGISTRY: dict[str, IconSpec] = {
    # Security level icons
    "level_basic": IconSpec("level_basic", "shield_basic.svg", "Basic Security Shield", "Basic protection level (Very Low impact)"),
    "level_standard": IconSpec("level_standard", "shield_standard.svg", "Standard Security Shield", "Standard recommended protection level"),
    "level_advanced": IconSpec("level_advanced", "shield_advanced.svg", "Advanced AI Shield", "Advanced protection with Deep Learning"),
    "level_maximum": IconSpec("level_maximum", "shield_maximum.svg", "Maximum Lock Shield", "Maximum strict protection level"),
    "level_lockdown": IconSpec("level_lockdown", "shield_lockdown.svg", "Lockdown Fortress Shield", "Lockdown paranoid mode (PIN protected)"),
    "level_custom": IconSpec("level_custom", "shield_custom.svg", "Custom Security Shield", "Custom user-configured protection settings"),
    # Feature icons
    "signature": IconSpec("signature", "fingerprint.svg", "Signature Scan Icon", "Signature-based known-threat detection"),
    "heuristic": IconSpec("heuristic", "magnifier.svg", "Heuristic Analysis Icon", "Static heuristic threat analysis"),
    "deep_learning": IconSpec("deep_learning", "brain_chip.svg", "Deep Learning Icon", "Neural deep-learning threat classifier"),
    "behavior_monitor": IconSpec("behavior_monitor", "eye.svg", "Behavior Monitor Icon", "Runtime behavior monitoring"),
    "real_time": IconSpec("real_time", "radar.svg", "Real-Time Protection Icon", "Real-time protection shield"),
    "downloads": IconSpec("downloads", "download.svg", "Downloads Monitor Icon", "Automatic scan for downloaded files"),
    "usb": IconSpec("usb", "usb.svg", "USB Drive Monitor Icon", "External & USB drive monitoring"),
    "email": IconSpec("email", "envelope.svg", "Email Attachment Icon", "Email attachment inspection"),
    "archives": IconSpec("archives", "archive.svg", "Archive Scanner Icon", "Nested archive inspection depth"),
    "schedule": IconSpec("schedule", "clock.svg", "Scheduled Scan Icon", "Automated scheduled scans"),
    "auto_quarantine": IconSpec("auto_quarantine", "vault_lock.svg", "Auto-Quarantine Vault Icon", "Reversible automatic quarantine threshold"),
    "performance": IconSpec("performance", "gauge.svg", "Performance Meter Icon", "Estimated CPU/RAM impact"),
    "warning": IconSpec("warning", "warning.svg", "Warning Triangle Icon", "Warning notice"),
    "confirmation": IconSpec("confirmation", "check_circle.svg", "Confirmation Check Icon", "Confirmed or verified"),
    "info": IconSpec("info", "info_circle.svg", "Information Icon", "More information"),
    "gaming_mode": IconSpec("gaming_mode", "gamepad.svg", "Gaming Silent Mode Icon", "Pause popups & animations during fullscreen apps"),
    # App navigation, status & actions
    "status_safe": IconSpec("status_safe", "status_safe.svg", "Safe Status", "No threats detected"),
    "status_suspicious": IconSpec("status_suspicious", "status_suspicious.svg", "Suspicious Status", "Warning or suspicious indicators"),
    "status_infected": IconSpec("status_infected", "status_infected.svg", "Threat Blocked Status", "High-risk threat detected"),
    "status_corrupted": IconSpec("status_corrupted", "status_corrupted.svg", "Corrupted File Status", "Truncated or corrupted file structure"),
    "nav_home": IconSpec("nav_home", "shield_standard.svg", "Protection Home", "Protection dashboard"),
    "nav_scan": IconSpec("nav_scan", "scan.svg", "File Scanner", "Static file & folder scanner"),
    "nav_quarantine": IconSpec("nav_quarantine", "vault_lock.svg", "Quarantine Vault", "Reversible quarantine vault"),
    "nav_chat": IconSpec("nav_chat", "chat.svg", "Shadow AI Chat", "Shadow AI Security Assistant"),
    "nav_levels": IconSpec("nav_levels", "shield_advanced.svg", "Security Levels", "Configure security presets & custom toggles"),
    "nav_settings": IconSpec("nav_settings", "settings.svg", "Settings", "Cloud AI & API key settings"),
    "copy": IconSpec("copy", "copy.svg", "Copy Text", "Copy response to clipboard"),
    "fallback_default": IconSpec("fallback_default", "fallback_default.svg", "Default Icon", "ShadowTrace icon"),
}


class IconManager:
    """Loads, validates, recolors, and caches bundled SVG icons with safe fallback."""

    def __init__(
        self,
        icons_dir: Optional[Path] = None,
        *,
        high_contrast: bool = False,
    ) -> None:
        self._dir = Path(icons_dir) if icons_dir is not None else ICONS_DIR
        self._high_contrast = high_contrast
        self._svg_cache: dict[tuple[str, str, int], str] = {}

    @property
    def icons_dir(self) -> Path:
        return self._dir

    def set_high_contrast(self, enabled: bool) -> None:
        self._high_contrast = bool(enabled)
        self._svg_cache.clear()

    def get_spec(self, icon_name: str) -> IconSpec:
        """Return IconSpec for `icon_name`, falling back cleanly to `fallback_default`."""
        spec = ICON_REGISTRY.get(icon_name)
        if spec is None:
            logger.warning("Requested unknown icon '%s'; falling back to default icon.", icon_name)
            return ICON_REGISTRY["fallback_default"]
        return spec

    def normalize_size(self, size: int) -> int:
        """Snap requested pixel size to the standard 16 / 24 / 32 px grid."""
        if size in VALID_ICON_SIZES:
            return size
        return min(VALID_ICON_SIZES, key=lambda s: abs(s - int(size)))

    def get_svg_markup(
        self,
        icon_name: str,
        *,
        color: Optional[str] = None,
        size: int = 24,
    ) -> str:
        """Return recolored SVG XML string at grid size (16/24/32 px); never raises on missing file."""
        snapped = self.normalize_size(size)
        effective_color = "#FFFFFF" if self._high_contrast else (color or "#E5E7EB")
        cache_key = (icon_name, effective_color, snapped)
        cached = self._svg_cache.get(cache_key)
        if cached is not None:
            return cached

        spec = self.get_spec(icon_name)
        raw_svg = self._read_svg_or_fallback(spec.filename)
        recolored = (
            raw_svg.replace("currentColor", effective_color)
            .replace('width="24"', f'width="{snapped}"')
            .replace('height="24"', f'height="{snapped}"')
        )
        self._svg_cache[cache_key] = recolored
        return recolored

    def get_qicon(
        self,
        icon_name: str,
        *,
        color: Optional[str] = None,
        size: int = 24,
    ) -> Any:
        """Render a crisp PySide6 QIcon from the recolored SVG (requires PySide6 when GUI runs)."""
        from PySide6.QtCore import QByteArray
        from PySide6.QtGui import QIcon, QPainter, QPixmap
        from PySide6.QtSvg import QSvgRenderer

        snapped = self.normalize_size(size)
        svg_bytes = self.get_svg_markup(icon_name, color=color, size=snapped).encode("utf-8")
        renderer = QSvgRenderer(QByteArray(svg_bytes))
        pixmap = QPixmap(snapped, snapped)
        pixmap.fill(0)
        painter = QPainter(pixmap)
        renderer.render(painter)
        painter.end()
        return QIcon(pixmap)

    def _read_svg_or_fallback(self, filename: str) -> str:
        target = self._dir / filename
        try:
            if target.exists():
                return target.read_text(encoding="utf-8")
        except OSError as exc:
            logger.warning("Failed reading SVG '%s': %s", target, exc)

        fallback_file = self._dir / ICON_REGISTRY["fallback_default"].filename
        try:
            if fallback_file.exists():
                return fallback_file.read_text(encoding="utf-8")
        except OSError:
            pass
        return _INLINE_FALLBACK_SVG
