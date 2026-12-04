"""Task 8: Dual Theme System — 'Jarvis View' (Dark Neon HUD, default) & 'Classic View' (Light Blue/White).

Both themes share the exact same layout, spacing grid, accessible screen-reader labels,
scalable font sizing, and optional high-contrast accessibility mode.
"""

from __future__ import annotations

from dataclasses import dataclass

VALID_THEMES = ("jarvis", "classic")


@dataclass(frozen=True, slots=True)
class ThemeSpec:
    key: str
    display_name: str
    bg_primary: str
    bg_card: str
    bg_sidebar: str
    border: str
    text_primary: str
    text_muted: str
    accent: str
    accent_secondary: str


THEME_SPECS: dict[str, ThemeSpec] = {
    "jarvis": ThemeSpec(
        key="jarvis",
        display_name="Jarvis View (Dark Neon HUD)",
        bg_primary="#060B14",
        bg_card="#0F172A",
        bg_sidebar="#09101D",
        border="#1E293B",
        text_primary="#F8FAFC",
        text_muted="#94A3B8",
        accent="#22D3EE",
        accent_secondary="#10B981",
    ),
    "classic": ThemeSpec(
        key="classic",
        display_name="Classic View (Clean Light Blue/White)",
        bg_primary="#F1F5F9",
        bg_card="#FFFFFF",
        bg_sidebar="#E2E8F0",
        border="#CBD5E1",
        text_primary="#0F172A",
        text_muted="#475569",
        accent="#0284C7",
        accent_secondary="#059669",
    ),
}


def build_dual_theme_qss(
    theme: str = "jarvis",
    *,
    high_contrast: bool = False,
    font_scale: float = 1.0,
) -> str:
    """Build a complete Qt QSS stylesheet for 'jarvis' or 'classic' with font scaling."""
    key = theme.strip().lower()
    if key not in THEME_SPECS:
        key = "jarvis"
    spec = THEME_SPECS[key]
    scale = max(0.85, min(1.5, float(font_scale)))
    base_px = int(round(13 * scale))
    title_px = int(round(18 * scale))
    metric_px = int(round(20 * scale))

    border_col = "#FFFFFF" if (high_contrast and key == "jarvis") else (
        "#000000" if high_contrast else spec.border
    )
    text_col = "#FFFFFF" if (high_contrast and key == "jarvis") else (
        "#000000" if high_contrast else spec.text_primary
    )
    muted_col = "#E2E8F0" if (high_contrast and key == "jarvis") else (
        "#1E293B" if high_contrast else spec.text_muted
    )

    return f"""
    QMainWindow, QWidget {{
        background-color: {spec.bg_primary};
        color: {text_col};
        font-family: "Segoe UI", "Inter", "Roboto", sans-serif;
        font-size: {base_px}px;
    }}
    QFrame#Sidebar {{
        background-color: {spec.bg_sidebar};
        border-right: 1px solid {border_col};
    }}
    QFrame#Card, QFrame#TileCard {{
        background-color: {spec.bg_card};
        border: 1px solid {border_col};
        border-radius: 10px;
    }}
    QFrame#TileCard:hover {{
        border: 1px solid {spec.accent};
    }}
    QLabel#SectionTitle {{
        font-size: {title_px}px;
        font-weight: 700;
        color: {text_col};
    }}
    QLabel#MetricValue {{
        font-size: {metric_px}px;
        font-weight: 700;
        color: {spec.accent};
    }}
    QLabel#MutedText {{
        color: {muted_col};
    }}
    QPushButton {{
        background-color: {spec.bg_card};
        color: {text_col};
        border: 1px solid {border_col};
        border-radius: 7px;
        padding: 7px 14px;
        font-weight: 600;
    }}
    QPushButton:hover {{
        border-color: {spec.accent};
    }}
    QPushButton#PrimaryButton {{
        background-color: {spec.accent_secondary};
        color: #FFFFFF;
        border: 1px solid {spec.accent_secondary};
    }}
    QPushButton#JarvisButton {{
        background-color: {spec.accent};
        color: #06131E;
        border: 1px solid {spec.accent};
    }}
    QPushButton#DangerButton {{
        background-color: #DC2626;
        color: #FFFFFF;
        border: 1px solid #EF4444;
    }}
    QPushButton#FloatingShadowBtn {{
        background-color: {spec.accent};
        color: #06131E;
        border: 2px solid {text_col};
        border-radius: 22px;
        padding: 8px 16px;
        font-weight: 700;
    }}
    QTableWidget {{
        background-color: {spec.bg_card};
        border: 1px solid {border_col};
        gridline-color: {border_col};
    }}
    """
