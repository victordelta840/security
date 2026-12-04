"""Quick Heal + Jarvis HUD stylesheet (PySide6==6.7.2 QSS).

Single-elevation dark security console palette:
- Canvas: #090D16 (deep obsidian slate)
- Surface: #111827 with crisp 1px #1F2937 borders
- Protection Accent: #10B981 (Quick Heal emerald)
- Jarvis AI Accent: #06B6D4 (HUD cyan)
- Alert Accents: #F59E0B (amber warning), #EF4444 (critical block)
"""

from __future__ import annotations

JARVIS_QSS = """
QMainWindow, QWidget {
    background-color: #090D16;
    color: #E5E7EB;
    font-family: "Segoe UI", "Inter", "Ubuntu", sans-serif;
    font-size: 13px;
}

QFrame#Sidebar {
    background-color: #0D1321;
    border-right: 1px solid #1F2937;
}

QFrame#Card {
    background-color: #111827;
    border: 1px solid #1F2937;
    border-radius: 10px;
}

QFrame#SafeModeBanner {
    background-color: #3B2809;
    border: 1px solid #B45309;
    border-radius: 8px;
}

QLabel#BrandTitle {
    color: #F9FAFB;
    font-size: 16px;
    font-weight: 700;
    letter-spacing: 0.5px;
}

QLabel#SectionTitle {
    color: #F9FAFB;
    font-size: 18px;
    font-weight: 700;
}

QLabel#MutedText {
    color: #9CA3AF;
    font-size: 12px;
}

QLabel#MetricValue {
    color: #F9FAFB;
    font-size: 22px;
    font-weight: 700;
}

QPushButton {
    background-color: #1F2937;
    color: #F3F4F6;
    border: 1px solid #374151;
    border-radius: 7px;
    padding: 7px 14px;
    font-weight: 600;
}

QPushButton:hover {
    background-color: #293548;
    border-color: #4B5563;
}

QPushButton:disabled {
    background-color: #111827;
    color: #6B7280;
    border-color: #1F2937;
}

QPushButton#NavButton {
    background-color: transparent;
    border: 1px solid transparent;
    text-align: left;
    padding: 10px 14px;
    color: #9CA3AF;
    border-radius: 8px;
}

QPushButton#NavButton:hover {
    background-color: #162033;
    color: #F3F4F6;
}

QPushButton#NavButton[active="true"] {
    background-color: #064E3B;
    border: 1px solid #10B981;
    color: #ECFDF5;
}

QPushButton#PrimaryButton {
    background-color: #059669;
    border: 1px solid #10B981;
    color: #FFFFFF;
}

QPushButton#PrimaryButton:hover {
    background-color: #047857;
}

QPushButton#JarvisButton {
    background-color: #0E7490;
    border: 1px solid #06B6D4;
    color: #ECFEFF;
}

QPushButton#JarvisButton:hover {
    background-color: #155E75;
}

QPushButton#DangerButton {
    background-color: #991B1B;
    border: 1px solid #EF4444;
    color: #FEF2F2;
}

QPushButton#DangerButton:hover {
    background-color: #7F1D1D;
}

QLineEdit, QPlainTextEdit, QTextEdit {
    background-color: #0B1120;
    color: #F3F4F6;
    border: 1px solid #374151;
    border-radius: 7px;
    padding: 7px 10px;
}

QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus {
    border: 1px solid #10B981;
}

QProgressBar {
    background-color: #1F2937;
    border: 1px solid #374151;
    border-radius: 6px;
    text-align: center;
    color: #F9FAFB;
    height: 18px;
}

QProgressBar::chunk {
    background-color: #10B981;
    border-radius: 5px;
}

QTableWidget {
    background-color: #0B1120;
    alternate-background-color: #111827;
    gridline-color: #1F2937;
    border: 1px solid #1F2937;
    border-radius: 8px;
    selection-background-color: #064E3B;
    selection-color: #ECFDF5;
}

QHeaderView::section {
    background-color: #111827;
    color: #9CA3AF;
    padding: 6px 8px;
    border: none;
    border-bottom: 1px solid #1F2937;
    font-weight: 600;
}

QCheckBox {
    spacing: 8px;
    color: #E5E7EB;
    font-weight: 600;
}

QCheckBox::indicator {
    width: 18px;
    height: 18px;
    border-radius: 4px;
    border: 1px solid #4B5563;
    background-color: #0B1120;
}

QCheckBox::indicator:checked {
    background-color: #10B981;
    border-color: #34D399;
}
"""
