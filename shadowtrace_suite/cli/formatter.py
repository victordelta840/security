"""Clean JSON and human-readable CLI output formatters.

Guarantees (Rule F):
- When `json_mode=True`, prints ONLY valid UTF-8 JSON to stdout (zero banners,
  ANSI codes, or stray log text).
- When `json_mode=False`, optionally uses `rich==13.7.1` if installed and falls
  back cleanly to standard-library tabular text so Safe Mode never fails.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Optional, TextIO


def emit_json(payload: dict[str, Any], *, stream: Optional[TextIO] = None) -> None:
    """Write strictly valid JSON to stdout (or provided stream)."""
    out = stream or sys.stdout
    out.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    out.flush()


def emit_human_table(
    title: str,
    columns: list[str],
    rows: list[list[str]],
    *,
    stream: Optional[TextIO] = None,
) -> None:
    """Render a crisp table using optional rich==13.7.1 or stdlib fallback."""
    out = stream or sys.stdout
    if out is sys.stdout:
        try:
            from rich.console import Console
            from rich.table import Table

            console = Console(file=out)
            table = Table(title=title, show_lines=False)
            for col in columns:
                table.add_column(col)
            for row in rows:
                table.add_row(*row)
            console.print(table)
            return
        except ImportError:
            pass

    # Standard-library plain-text table fallback (zero external dependencies)
    widths = [len(c) for c in columns]
    for row in rows:
        for i, cell in enumerate(row):
            if i < len(widths):
                widths[i] = max(widths[i], min(len(cell), 64))

    def _fmt_row(values: list[str]) -> str:
        parts = []
        for i, val in enumerate(values):
            text = val if len(val) <= 64 else val[:61] + "..."
            parts.append(text.ljust(widths[i]))
        return " | ".join(parts)

    out.write(f"\n{title}\n")
    out.write(_fmt_row(columns) + "\n")
    out.write("-+-".join("-" * w for w in widths) + "\n")
    if not rows:
        out.write("(no items)\n")
    else:
        for row in rows:
            out.write(_fmt_row(row) + "\n")
    out.flush()


def emit_human_kv(
    title: str,
    items: list[tuple[str, str]],
    *,
    stream: Optional[TextIO] = None,
) -> None:
    """Render a clean key-value summary section."""
    out = stream or sys.stdout
    out.write(f"\n{title}\n")
    out.write("-" * len(title) + "\n")
    pad = max((len(k) for k, _ in items), default=12)
    for key, val in items:
        out.write(f"{key.ljust(pad)} : {val}\n")
    out.flush()
