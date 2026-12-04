"""Task 9.4: Script & Living-off-the-Land (LOLBin) Command-Line & Macro Monitor.

Detects:
- Suspicious PowerShell / WScript / CScript / mshta / cmd / regsvr32 / certutil
  command lines (encoded commands, download-and-execute patterns, hidden windows).
- Office applications spawning script interpreters or shells (winword -> powershell/cmd).
- Macro-enabled documents (.docm, .xlsm, .pptm, .dotm) originating from Downloads/Temp.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ..security.advanced_levels import AdvancedSecurityLevel

_LOLBIN_NAMES = frozenset(
    {
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
        "wscript",
        "wscript.exe",
        "cscript",
        "cscript.exe",
        "mshta",
        "mshta.exe",
        "cmd",
        "cmd.exe",
        "regsvr32",
        "regsvr32.exe",
        "certutil",
        "certutil.exe",
        "rundll32",
        "rundll32.exe",
    }
)

_OFFICE_PARENTS = frozenset(
    {
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "msaccess.exe",
        "soffice.bin",
    }
)

_MACRO_EXTENSIONS = frozenset({".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".xlam"})

_SUSPICIOUS_CMD_PATTERNS: tuple[tuple[re.Pattern[str], float, str], ...] = (
    (
        re.compile(r"(?:-enc(?:odedcommand)?|/enc)\s+[A-Za-z0-9+/=]{16,}", re.IGNORECASE),
        0.90,
        "Encoded PowerShell/script command payload",
    ),
    (
        re.compile(r"(?:iex|invoke-expression).*(?:downloadstring|webclient|iwr|irm|curl|wget)", re.IGNORECASE),
        0.95,
        "In-memory download-and-execute script pattern",
    ),
    (
        re.compile(r"(?:-w(?:indowstyle)?\s+hidden|-nop(?:rofile)?.*-ep\s+bypass)", re.IGNORECASE),
        0.70,
        "Hidden window or ExecutionPolicy bypass flags",
    ),
    (
        re.compile(r"mshta(?:\.exe)?\s+(?:https?://|javascript:|vbscript:)", re.IGNORECASE),
        0.92,
        "mshta executing remote or inline script",
    ),
    (
        re.compile(r"regsvr32(?:\.exe)?\s+.*(?:/i:https?://|scrobj\.dll)", re.IGNORECASE),
        0.92,
        "regsvr32 Squiblydoo remote scriptlet execution",
    ),
    (
        re.compile(r"certutil(?:\.exe)?\s+.*(?:-urlcache|-decode)", re.IGNORECASE),
        0.85,
        "certutil used as downloader or payload decoder",
    ),
)


@dataclass(frozen=True, slots=True)
class ScriptInspectionResult:
    flagged: bool
    action: str  # "allow" | "alert" | "block"
    risk_score: float
    indicators: tuple[str, ...]


class ScriptAndLolbinMonitor:
    """Inspects script command lines, Office parent-child spawns, and downloaded macros."""

    def __init__(self, *, enabled: bool = True) -> None:
        self.enabled = enabled

    def inspect_command(
        self,
        process_name: str,
        command_line: str,
        *,
        parent_name: Optional[str] = None,
        level: AdvancedSecurityLevel = AdvancedSecurityLevel.STANDARD,
    ) -> ScriptInspectionResult:
        if not self.enabled or level == AdvancedSecurityLevel.BASIC:
            return ScriptInspectionResult(False, "allow", 0.0, ())

        proc = Path(process_name).name.lower()
        parent = Path(parent_name).name.lower() if parent_name else ""
        indicators: list[str] = []
        score = 0.0

        if parent in _OFFICE_PARENTS and proc in _LOLBIN_NAMES:
            score = max(score, 0.94)
            indicators.append(f"Office application ({parent}) spawned script/shell ({proc}).")

        if proc in _LOLBIN_NAMES or any(tok in command_line.lower() for tok in ("powershell", "mshta", "regsvr32", "certutil")):
            for pattern, pat_score, desc in _SUSPICIOUS_CMD_PATTERNS:
                if pattern.search(command_line):
                    score = max(score, pat_score)
                    indicators.append(desc)

        if not indicators:
            return ScriptInspectionResult(False, "allow", 0.0, ())

        if level in (AdvancedSecurityLevel.MAXIMUM, AdvancedSecurityLevel.LOCKDOWN) and score >= 0.70:
            action = "block"
        elif level == AdvancedSecurityLevel.ADVANCED and score >= 0.90:
            action = "block"
        else:
            action = "alert"

        return ScriptInspectionResult(
            flagged=True,
            action=action,
            risk_score=round(score, 4),
            indicators=tuple(indicators),
        )

    def inspect_document_path(
        self,
        file_path: str | Path,
        *,
        level: AdvancedSecurityLevel = AdvancedSecurityLevel.STANDARD,
    ) -> ScriptInspectionResult:
        if not self.enabled or level == AdvancedSecurityLevel.BASIC:
            return ScriptInspectionResult(False, "allow", 0.0, ())

        p = Path(str(file_path))
        ext = p.suffix.lower()
        lower_full = str(p).lower()
        if ext in _MACRO_EXTENSIONS and any(
            folder in lower_full for folder in ("downloads", "temp", "tmp", "appdata")
        ):
            action = "block" if level in (AdvancedSecurityLevel.MAXIMUM, AdvancedSecurityLevel.LOCKDOWN) else "alert"
            return ScriptInspectionResult(
                flagged=True,
                action=action,
                risk_score=0.78,
                indicators=(f"Macro-enabled Office document ({ext}) located in untrusted downloads/temp folder.",),
            )
        return ScriptInspectionResult(False, "allow", 0.0, ())
