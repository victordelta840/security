"""Sanitized command-intent parser for ShadowTrace voice and Jarvis commands (Rule E & F).

Handles:
- English and Hinglish phrasing ("quick scan", "status batao", "shield on karo", etc.)
- Low-confidence recognition -> returns `IntentStatus.NEEDS_CLARIFICATION` with
  a friendly "Did you mean ...?" prompt.
- Conflicting single-utterance commands ("start and cancel scan", "enable and disable")
  -> returns `IntentStatus.CONFLICT`.
- Repeated commands inside a short debounce window -> returns
  `IntentStatus.DUPLICATE_IGNORED` so actions never double-fire.
- Destructive intents (quarantine/restore) always set `requires_confirmation=True`.

Uses `rapidfuzz==3.9.6` when installed, falling back automatically to Python 3.11
stdlib `difflib.SequenceMatcher` so Safe Mode and unit tests work with zero deps.
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from enum import Enum
from typing import Optional

try:
    from rapidfuzz import fuzz as _rf_fuzz

    def _fuzzy_similarity(a: str, b: str) -> float:
        return float(_rf_fuzz.token_set_ratio(a, b)) / 100.0
except ImportError:
    def _fuzzy_similarity(a: str, b: str) -> float:
        # Token-order-tolerant stdlib similarity fallback
        seq_direct = SequenceMatcher(None, a, b).ratio()
        a_sorted = " ".join(sorted(a.split()))
        b_sorted = " ".join(sorted(b.split()))
        seq_sorted = SequenceMatcher(None, a_sorted, b_sorted).ratio()
        return max(seq_direct, seq_sorted)


class IntentType(str, Enum):
    """Canonical ShadowTrace voice/Jarvis intents."""

    QUICK_SCAN = "quick_scan"
    SCAN_TARGET = "scan_target"
    PAUSE_SCAN = "pause_scan"
    RESUME_SCAN = "resume_scan"
    CANCEL_SCAN = "cancel_scan"
    SHOW_STATUS = "show_status"
    TOGGLE_SHIELD = "toggle_shield"
    SET_SECURITY_LEVEL = "set_security_level"
    GET_SECURITY_LEVEL = "get_security_level"
    QUARANTINE_FILE = "quarantine_file"
    RESTORE_FILE = "restore_file"
    LIST_QUARANTINE = "list_quarantine"
    ASK_AI = "ask_ai"
    STOP_SPEAKING = "stop_speaking"
    HELP = "help"
    UNKNOWN = "unknown"


class IntentStatus(str, Enum):
    """Resolution status of a parsed utterance."""

    MATCHED = "matched"
    NEEDS_CLARIFICATION = "needs_clarification"
    CONFLICT = "conflict"
    DUPLICATE_IGNORED = "duplicate_ignored"
    EMPTY = "empty"
    UNKNOWN = "unknown"


@dataclass(slots=True)
class ParsedIntent:
    """Structured result emitted by CommandIntentParser."""

    intent: IntentType
    status: IntentStatus
    confidence: float
    raw_text: str
    sanitized_text: str
    parameters: dict[str, str] = field(default_factory=dict)
    requires_confirmation: bool = False
    clarification_prompt: Optional[str] = None
    suggested_intent: Optional[IntentType] = None
    reason: Optional[str] = None


_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_SHELL_META_RE = re.compile(r"[;&|`$<>]")
_WAKE_PREFIX_RE = re.compile(r"^(?:hey\s+|ok\s+|okay\s+|hello\s+)?(?:jarvis|shadowtrace|shadow\s+trace)[,\s:-]*", re.IGNORECASE)
_WHITESPACE_RE = re.compile(r"\s+")

# Canonical training phrases mapped to IntentType + readable label for "Did you mean...?"
_CANONICAL_PHRASES: list[tuple[str, IntentType, str]] = [
    ("quick scan", IntentType.QUICK_SCAN, "run a quick scan"),
    ("run quick scan", IntentType.QUICK_SCAN, "run a quick scan"),
    ("start quick health scan", IntentType.QUICK_SCAN, "run a quick scan"),
    ("quick scan karo", IntentType.QUICK_SCAN, "run a quick scan"),
    ("scan file", IntentType.SCAN_TARGET, "scan a file or folder"),
    ("scan folder", IntentType.SCAN_TARGET, "scan a file or folder"),
    ("file scan karo", IntentType.SCAN_TARGET, "scan a file or folder"),
    ("pause scan", IntentType.PAUSE_SCAN, "pause the active scan"),
    ("scan roko", IntentType.PAUSE_SCAN, "pause the active scan"),
    ("resume scan", IntentType.RESUME_SCAN, "resume the paused scan"),
    ("continue scan", IntentType.RESUME_SCAN, "resume the paused scan"),
    ("cancel scan", IntentType.CANCEL_SCAN, "cancel the active scan"),
    ("abort scan", IntentType.CANCEL_SCAN, "cancel the active scan"),
    ("stop scan", IntentType.CANCEL_SCAN, "cancel the active scan"),
    ("show status", IntentType.SHOW_STATUS, "show protection status"),
    ("protection status", IntentType.SHOW_STATUS, "show protection status"),
    ("system status", IntentType.SHOW_STATUS, "show protection status"),
    ("status batao", IntentType.SHOW_STATUS, "show protection status"),
    ("enable shield", IntentType.TOGGLE_SHIELD, "enable a protection shield"),
    ("disable shield", IntentType.TOGGLE_SHIELD, "disable a protection shield"),
    ("turn on shield", IntentType.TOGGLE_SHIELD, "enable a protection shield"),
    ("turn off shield", IntentType.TOGGLE_SHIELD, "disable a protection shield"),
    ("set security level", IntentType.SET_SECURITY_LEVEL, "change security level"),
    ("switch security level", IntentType.SET_SECURITY_LEVEL, "change security level"),
    ("activate lockdown", IntentType.SET_SECURITY_LEVEL, "change security level"),
    ("enable lockdown", IntentType.SET_SECURITY_LEVEL, "change security level"),
    ("which level am i on", IntentType.GET_SECURITY_LEVEL, "check current security level"),
    ("what security level am i on", IntentType.GET_SECURITY_LEVEL, "check current security level"),
    ("current security level", IntentType.GET_SECURITY_LEVEL, "check current security level"),
    ("quarantine file", IntentType.QUARANTINE_FILE, "quarantine the selected file"),
    ("move to quarantine", IntentType.QUARANTINE_FILE, "quarantine the selected file"),
    ("restore file", IntentType.RESTORE_FILE, "restore a quarantined file"),
    ("restore from quarantine", IntentType.RESTORE_FILE, "restore a quarantined file"),
    ("open quarantine", IntentType.LIST_QUARANTINE, "list quarantined files"),
    ("show quarantine vault", IntentType.LIST_QUARANTINE, "list quarantined files"),
    ("stop speaking", IntentType.STOP_SPEAKING, "stop voice output"),
    ("be quiet", IntentType.STOP_SPEAKING, "stop voice output"),
    ("chup raho", IntentType.STOP_SPEAKING, "stop voice output"),
    ("help", IntentType.HELP, "list available voice commands"),
    ("what can you do", IntentType.HELP, "list available voice commands"),
]

# Opposing action pairs that indicate conflicting instructions inside one utterance
_CONFLICT_PAIRS: tuple[tuple[tuple[str, ...], tuple[str, ...], str], ...] = (
    (
        ("start", "run", "begin"),
        ("cancel", "abort", "stop"),
        "Conflicting command: you asked to both start and cancel/stop.",
    ),
    (
        ("pause", "hold"),
        ("resume", "continue"),
        "Conflicting command: you asked to both pause and resume.",
    ),
    (
        ("enable", "turn on", "activate", "on karo"),
        ("disable", "turn off", "deactivate", "off karo"),
        "Conflicting command: you asked to both enable and disable a shield.",
    ),
    (
        ("quarantine",),
        ("restore",),
        "Conflicting command: you asked to both quarantine and restore.",
    ),
)

_QUESTION_STARTERS = (
    "why ",
    "how ",
    "what ",
    "explain ",
    "tell me ",
    "can you explain",
    "fix ",
    "remediate ",
    "kya ",
    "kaise ",
    "samjhao ",
    "batao ",
)

_SHIELD_ALIASES: dict[str, str] = {
    "lockfile": "lockfileIntegrity",
    "lock file": "lockfileIntegrity",
    "integrity": "lockfileIntegrity",
    "install": "installHookGuard",
    "hook": "installHookGuard",
    "typosquat": "typosquatShield",
    "confusion": "typosquatShield",
    "workflow": "workflowFirewall",
    "firewall": "workflowFirewall",
}


def sanitize_voice_text(raw_text: str, *, max_length: int = 500) -> str:
    """Clean recognized speech text, removing control chars and shell metacharacters."""
    if not isinstance(raw_text, str):
        return ""
    cleaned = _CONTROL_RE.sub(" ", raw_text)
    cleaned = _SHELL_META_RE.sub(" ", cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length].strip()
    return cleaned


def _contains_phrase(text: str, phrase: str) -> bool:
    return re.search(rf"\b{re.escape(phrase)}\b", text) is not None


class CommandIntentParser:
    """Thread-safe voice command parser with fuzzy matching, conflicts, and debounce."""

    HIGH_CONFIDENCE_THRESHOLD = 0.72
    LOW_CONFIDENCE_THRESHOLD = 0.45

    def __init__(self, *, debounce_seconds: float = 2.5) -> None:
        self._debounce_seconds = max(0.0, float(debounce_seconds))
        self._lock = threading.Lock()
        self._last_signature: Optional[tuple[IntentType, str]] = None
        self._last_timestamp: float = 0.0

    def reset_debounce(self) -> None:
        """Clear repeated-command tracking state."""
        with self._lock:
            self._last_signature = None
            self._last_timestamp = 0.0

    def parse(
        self,
        raw_text: str,
        *,
        asr_confidence: float = 1.0,
        now: Optional[float] = None,
    ) -> ParsedIntent:
        """Parse and validate a voice utterance into a structured `ParsedIntent`."""
        sanitized = sanitize_voice_text(raw_text)
        if not sanitized:
            return ParsedIntent(
                intent=IntentType.UNKNOWN,
                status=IntentStatus.EMPTY,
                confidence=0.0,
                raw_text=str(raw_text or ""),
                sanitized_text="",
                reason="No speech text detected.",
            )

        # Strip optional wake word ("Hey Jarvis, ...")
        stripped = _WAKE_PREFIX_RE.sub("", sanitized).strip()
        if not stripped:
            return ParsedIntent(
                intent=IntentType.HELP,
                status=IntentStatus.MATCHED,
                confidence=0.95,
                raw_text=raw_text,
                sanitized_text=sanitized,
                reason="Wake word detected; awaiting command.",
            )

        lower = stripped.lower()
        clamped_asr = max(0.0, min(1.0, float(asr_confidence)))

        # 1. Detect conflicting instructions inside the same utterance
        for group_a, group_b, conflict_msg in _CONFLICT_PAIRS:
            has_a = any(_contains_phrase(lower, p) for p in group_a)
            has_b = any(_contains_phrase(lower, p) for p in group_b)
            if has_a and has_b:
                return ParsedIntent(
                    intent=IntentType.UNKNOWN,
                    status=IntentStatus.CONFLICT,
                    confidence=0.0,
                    raw_text=raw_text,
                    sanitized_text=sanitized,
                    clarification_prompt=f"{conflict_msg} Please speak one action at a time.",
                    reason=conflict_msg,
                )

        # 2. Extract structured parameters & check direct rule matches
        params: dict[str, str] = {}
        direct_intent, direct_score, direct_label = self._match_structured(lower, stripped, params)

        best_intent = direct_intent
        best_score = direct_score
        best_label = direct_label

        # 3. Fuzzy match against canonical commands when not already a high-confidence structured hit
        if best_score < 0.90:
            for phrase, intent_type, label in _CANONICAL_PHRASES:
                sim = _fuzzy_similarity(lower, phrase)
                if sim > best_score:
                    best_score = sim
                    best_intent = intent_type
                    best_label = label

        # Combine fuzzy score with speech recognizer confidence
        combined_confidence = round(best_score * (0.35 + 0.65 * clamped_asr), 4)

        # Route open-ended security questions cleanly to Jarvis AI Advisor
        if (
            combined_confidence < self.HIGH_CONFIDENCE_THRESHOLD
            and any(lower.startswith(prefix) for prefix in _QUESTION_STARTERS)
            and clamped_asr >= 0.50
        ):
            best_intent = IntentType.ASK_AI
            params["prompt"] = stripped
            combined_confidence = round(max(0.78, clamped_asr * 0.9), 4)
            best_label = "ask Jarvis AI"

        requires_confirmation = best_intent in (
            IntentType.QUARANTINE_FILE,
            IntentType.RESTORE_FILE,
        )

        # 4. Low-confidence "Did you mean...?" band
        if self.LOW_CONFIDENCE_THRESHOLD <= combined_confidence < self.HIGH_CONFIDENCE_THRESHOLD:
            return ParsedIntent(
                intent=IntentType.UNKNOWN,
                status=IntentStatus.NEEDS_CLARIFICATION,
                confidence=combined_confidence,
                raw_text=raw_text,
                sanitized_text=sanitized,
                parameters=params,
                requires_confirmation=requires_confirmation,
                suggested_intent=best_intent,
                clarification_prompt=f"Did you mean '{best_label}'?",
                reason="Low recognition confidence; requesting user confirmation.",
            )

        if combined_confidence < self.LOW_CONFIDENCE_THRESHOLD:
            return ParsedIntent(
                intent=IntentType.UNKNOWN,
                status=IntentStatus.UNKNOWN,
                confidence=combined_confidence,
                raw_text=raw_text,
                sanitized_text=sanitized,
                clarification_prompt="I did not catch that command clearly. Try 'quick scan', 'show status', or 'help'.",
                reason="Below confidence threshold.",
            )

        # 5. Repeated-command deduplication window (except STOP_SPEAKING which should always act)
        ts = time.monotonic() if now is None else float(now)
        sig = (best_intent, lower)
        if best_intent != IntentType.STOP_SPEAKING and self._debounce_seconds > 0:
            with self._lock:
                if (
                    self._last_signature == sig
                    and (ts - self._last_timestamp) < self._debounce_seconds
                ):
                    return ParsedIntent(
                        intent=best_intent,
                        status=IntentStatus.DUPLICATE_IGNORED,
                        confidence=combined_confidence,
                        raw_text=raw_text,
                        sanitized_text=sanitized,
                        parameters=params,
                        requires_confirmation=requires_confirmation,
                        reason="Ignored repeated command within debounce window.",
                    )
                self._last_signature = sig
                self._last_timestamp = ts

        return ParsedIntent(
            intent=best_intent,
            status=IntentStatus.MATCHED,
            confidence=combined_confidence,
            raw_text=raw_text,
            sanitized_text=sanitized,
            parameters=params,
            requires_confirmation=requires_confirmation,
        )

    @staticmethod
    def _match_structured(
        lower: str,
        original: str,
        params: dict[str, str],
    ) -> tuple[IntentType, float, str]:
        """Extract intents with structured arguments (security levels, shields, scan target)."""
        # Security level query: "which level am i on?"
        if any(q in lower for q in ("which level", "what level", "what security level", "current security level")):
            return IntentType.GET_SECURITY_LEVEL, 0.96, "check current security level"

        # Security level switch: "set security level to maximum" / "activate lockdown"
        level_match = re.search(r"\b(basic|standard|balanced|advanced|maximum|lockdown)\b", lower)
        if level_match and (
            "security" in lower
            or "level" in lower
            or "mode" in lower
            or level_match.group(1) == "lockdown"
        ):
            params["level"] = level_match.group(1)
            return IntentType.SET_SECURITY_LEVEL, 0.96, f"set security level to {level_match.group(1)}"

        # Shield toggle: "enable workflow firewall" / "disable lockfile shield"
        if any(w in lower for w in ("shield", "guard", "firewall", "lockfile", "typosquat")):
            enable = any(_contains_phrase(lower, w) for w in ("enable", "turn on", "activate", "on karo"))
            disable = any(_contains_phrase(lower, w) for w in ("disable", "turn off", "deactivate", "off karo"))
            if enable or disable:
                params["enabled"] = "true" if enable else "false"
                for alias, key in _SHIELD_ALIASES.items():
                    if alias in lower:
                        params["shield_key"] = key
                        break
                verb = "enable" if enable else "disable"
                return IntentType.TOGGLE_SHIELD, 0.94, f"{verb} protection shield"

        # Targeted file/folder scan: "scan /tmp/foo" or "scan file report.pdf"
        scan_match = re.match(r"^(?:please\s+)?scan\s+(?:file\s+|folder\s+)?(.+)$", original, re.IGNORECASE)
        if scan_match and "quick" not in lower:
            candidate = scan_match.group(1).strip()
            if candidate and ".." not in candidate:
                params["target"] = candidate
                return IntentType.SCAN_TARGET, 0.92, f"scan {candidate}"

        # Quarantine ID restore: "restore q-a1b2c3d4e5f6"
        qid_match = re.search(r"\b(q-[a-f0-9]{12})\b", lower)
        if qid_match and "restore" in lower:
            params["quarantine_id"] = qid_match.group(1)
            return IntentType.RESTORE_FILE, 0.96, f"restore quarantined item {qid_match.group(1)}"

        # Direct AI prompt prefix: "ask jarvis ..." / "ask ai ..."
        ai_match = re.match(r"^(?:ask\s+(?:jarvis|ai)|jarvis\s+explain)\s+(.+)$", original, re.IGNORECASE)
        if ai_match:
            params["prompt"] = ai_match.group(1).strip()
            return IntentType.ASK_AI, 0.95, "ask Jarvis AI"

        return IntentType.UNKNOWN, 0.0, ""
