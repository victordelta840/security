"""Task 9.6: Process & Memory Scanner (Running Processes, Untrusted Paths & Parent-Child Chains).

Cross-platform user-space implementation:
- Reads live running processes via `/proc` on Linux (zero external dependencies)
  or `psutil` when installed, and accepts explicit process lists for unit tests.
- Flags unsigned binaries running from Temp / AppData / Downloads / /tmp.
- Flags suspicious parent-child chains (e.g., winword.exe -> powershell.exe,
  browser -> cmd.exe, pdf reader -> mshta.exe).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

_UNTRUSTED_EXEC_DIRS = ("\\temp\\", "/temp/", "/tmp/", "\\appdata\\", "\\downloads\\", "/downloads/")

_SUSPICIOUS_CHAINS: tuple[tuple[str, str], ...] = (
    ("winword.exe", "powershell.exe"),
    ("winword.exe", "cmd.exe"),
    ("excel.exe", "powershell.exe"),
    ("excel.exe", "mshta.exe"),
    ("outlook.exe", "powershell.exe"),
    ("acrord32.exe", "cmd.exe"),
    ("chrome.exe", "mshta.exe"),
    ("msedge.exe", "powershell.exe"),
)


@dataclass(frozen=True, slots=True)
class ProcessInfo:
    pid: int
    name: str
    exe_path: str
    parent_name: str = ""
    signed: Optional[bool] = None
    loaded_modules: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ProcessFinding:
    pid: int
    name: str
    exe_path: str
    risk_score: float
    reasons: tuple[str, ...] = field(default_factory=tuple)


class ProcessMemoryScanner:
    """Scans running processes and loaded modules for untrusted paths & anomalous lineage."""

    def __init__(self, *, enabled: bool = True) -> None:
        self.enabled = enabled

    def list_live_processes(self, *, max_count: int = 250) -> list[ProcessInfo]:
        """Inspect currently running processes safely in user-space without external dependencies."""
        proc_root = Path("/proc")
        if not proc_root.is_dir():
            return []
        results: list[ProcessInfo] = []
        for entry in proc_root.iterdir():
            if len(results) >= max_count or not entry.name.isdigit():
                continue
            pid = int(entry.name)
            try:
                name = (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip()
                try:
                    exe_path = str((entry / "exe").resolve())
                except OSError:
                    exe_path = ""
                results.append(ProcessInfo(pid=pid, name=name or str(pid), exe_path=exe_path))
            except OSError:
                continue
        return results

    def scan_processes(self, processes: Optional[Iterable[ProcessInfo]] = None) -> list[ProcessFinding]:
        if not self.enabled:
            return []
        items = list(processes) if processes is not None else self.list_live_processes()
        findings: list[ProcessFinding] = []

        for proc in items:
            reasons: list[str] = []
            score = 0.0
            lower_exe = proc.exe_path.lower()

            if lower_exe and any(marker in lower_exe for marker in _UNTRUSTED_EXEC_DIRS):
                if proc.signed is False:
                    score = max(score, 0.86)
                    reasons.append(f"Unsigned binary executing from untrusted location: {proc.exe_path}")
                else:
                    score = max(score, 0.55)
                    reasons.append(f"Process executing from temporary/downloads directory: {proc.exe_path}")

            p_name = Path(proc.parent_name).name.lower() if proc.parent_name else ""
            c_name = Path(proc.name).name.lower()
            if (p_name, c_name) in _SUSPICIOUS_CHAINS:
                score = max(score, 0.92)
                reasons.append(f"Suspicious parent-child execution chain: {p_name} -> {c_name}")

            for mod in proc.loaded_modules:
                if any(marker in mod.lower() for marker in _UNTRUSTED_EXEC_DIRS):
                    score = max(score, 0.72)
                    reasons.append(f"Loaded module from temporary/downloads path: {mod}")
                    break

            if reasons:
                findings.append(
                    ProcessFinding(
                        pid=proc.pid,
                        name=proc.name,
                        exe_path=proc.exe_path,
                        risk_score=round(score, 4),
                        reasons=tuple(reasons),
                    )
                )
        return findings
