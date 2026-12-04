"""Mandatory Privacy & Prompt-Injection Defense utilities for Task 7.

Guarantees:
- Never sends raw file contents to the cloud LLM.
- Redacts usernames from Windows (`C:\\Users\\<user>\\...`), macOS (`/Users/<user>/...`),
  and Linux (`/home/<user>/...`) paths before any cloud payload is built.
- Sanitizes and truncates all strings originating from scanned files and wraps them
  in explicit `<untrusted_file_data>...</untrusted_file_data>` delimiters.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable, Optional

FIRST_RUN_PRIVACY_DISCLOSURE = (
    "Cloud AI (Anthropic Claude) is OPTIONAL and OFF by default.\n\n"
    "When enabled, ShadowTrace NEVER uploads raw file contents. It sends ONLY redacted "
    "security metadata: file name, size, type, SHA-256 hash, scanner/DL risk score, "
    "top threat indicators, entropy, flagged imports, and corruption status. Usernames "
    "are automatically redacted from paths (e.g., C:\\Users\\<user>\\...).\n\n"
    "Turn on 'Local only mode' anytime to stay 100% offline using the built-in fallback assistant."
)

_WIN_USER_RE = re.compile(r"([A-Za-z]:\\Users\\)([^\\/:*?\"<>|]+)", re.IGNORECASE)
_MAC_USER_RE = re.compile(r"(/Users/)([^/]+)")
_LINUX_USER_RE = re.compile(r"(/home/)([^/]+)")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_TAG_ESCAPE_RE = re.compile(r"</?untrusted_file_data>", re.IGNORECASE)


def redact_path(raw_path: str | Path) -> str:
    """Redact OS usernames from Windows, macOS, and Linux file paths."""
    text = str(raw_path or "")
    text = _WIN_USER_RE.sub(r"\1<user>", text)
    text = _MAC_USER_RE.sub(r"\1<user>", text)
    text = _LINUX_USER_RE.sub(r"\1<user>", text)
    return text


def sanitize_untrusted_text(raw: Any, *, max_length: int = 240) -> str:
    """Strip control characters, neutralize delimiter spoofing, and truncate untrusted strings."""
    text = str(raw or "")
    text = _CONTROL_RE.sub(" ", text)
    text = _TAG_ESCAPE_RE.sub("[redacted-tag]", text)
    text = " ".join(text.split())
    if len(text) > max_length:
        text = text[: max_length - 3] + "..."
    return text


def wrap_untrusted_data(raw: Any, *, max_length: int = 240) -> str:
    """Wrap any file-originating string in explicit untrusted delimiters for prompt-injection defense."""
    cleaned = sanitize_untrusted_text(raw, max_length=max_length)
    return f"<untrusted_file_data>{cleaned}</untrusted_file_data>"


def build_safe_file_metadata(
    *,
    file_id: str,
    file_path: str | Path,
    size_bytes: int,
    sha256: str,
    verdict: str,
    risk_score: float,
    indicators: Iterable[str] = (),
    entropy: Optional[float] = None,
    flagged_imports: Iterable[str] = (),
    corrupted: bool = False,
    dl_score: Optional[float] = None,
) -> dict[str, Any]:
    """Build a strictly metadata-only, redacted, injection-wrapped file report for the LLM.

    Raw file bytes or source code are NEVER accepted or included.
    """
    raw_path_str = _TAG_ESCAPE_RE.sub("[redacted-tag]", str(file_path))
    redacted = redact_path(raw_path_str)
    # Extract basename safely across Windows (\) and POSIX (/) paths
    parts = [seg for seg in re.split(r"[\\/]+", raw_path_str) if seg]
    file_name_raw = parts[-1] if parts else "unknown"
    suffix_raw = Path(file_name_raw).suffix.lower() or "unknown"
    safe_indicators = [wrap_untrusted_data(ind, max_length=180) for ind in list(indicators)[:10]]
    safe_imports = [wrap_untrusted_data(imp, max_length=80) for imp in list(flagged_imports)[:15]]

    return {
        "file_id": sanitize_untrusted_text(file_id, max_length=64),
        "file_name": wrap_untrusted_data(file_name_raw, max_length=120),
        "redacted_path": wrap_untrusted_data(redacted, max_length=220),
        "file_type": sanitize_untrusted_text(suffix_raw, max_length=24),
        "size_bytes": max(0, int(size_bytes)),
        "sha256": sanitize_untrusted_text(sha256, max_length=64),
        "engine_verdict": sanitize_untrusted_text(verdict, max_length=24),
        "risk_score_0_100": round(max(0.0, min(100.0, float(risk_score) * (100.0 if risk_score <= 1.0 else 1.0))), 1),
        "dl_risk_score": round(max(0.0, min(1.0, float(dl_score))), 4) if dl_score is not None else None,
        "entropy": round(max(0.0, min(8.0, float(entropy))), 3) if entropy is not None else None,
        "corrupted": bool(corrupted),
        "top_indicators": safe_indicators,
        "flagged_imports": safe_imports,
    }
