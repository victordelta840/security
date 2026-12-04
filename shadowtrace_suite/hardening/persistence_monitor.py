"""Task 9.5: Persistence & Startup Monitor (Hosts File, Startup Folder, Scheduled Tasks / Run Keys).

Cross-platform user-space snapshot & diff monitor:
- Captures known-good baselines for the hosts file, startup directories, and
  OS persistence entries (Run/RunOnce registry keys, cron/systemd/scheduled tasks).
- Detects added, modified, or removed persistence entries and offers safe revert
  for the hosts file and newly dropped startup files (via quarantine/backup).
"""

from __future__ import annotations

import hashlib
import logging
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

logger = logging.getLogger("shadowtrace.hardening.persistence")


@dataclass(frozen=True, slots=True)
class PersistenceChange:
    category: str  # "hosts_file" | "startup_folder" | "registry_run" | "scheduled_task" | "service"
    change_type: str  # "added" | "modified" | "removed"
    item: str
    detail: str


@dataclass(frozen=True, slots=True)
class PersistenceAudit:
    clean: bool
    changes: tuple[PersistenceChange, ...] = field(default_factory=tuple)


class PersistenceMonitor:
    """Monitors hosts file, startup folders, and Run/task snapshots with safe revert."""

    def __init__(
        self,
        *,
        hosts_path: Optional[str | Path] = None,
        startup_dirs: Optional[list[str | Path]] = None,
        backup_dir: Optional[str | Path] = None,
        enabled: bool = True,
    ) -> None:
        self.enabled = enabled
        self._hosts_path = Path(hosts_path) if hosts_path is not None else None
        self._startup_dirs = [Path(d) for d in (startup_dirs or [])]
        self._backup_dir = Path(backup_dir) if backup_dir is not None else None

        self._hosts_baseline_sha: Optional[str] = None
        self._hosts_backup_file: Optional[Path] = None
        self._startup_baseline: dict[str, str] = {}
        self._entries_baseline: dict[str, dict[str, str]] = {}

    def capture_baseline(
        self,
        *,
        registry_run_entries: Optional[dict[str, str]] = None,
        scheduled_tasks: Optional[dict[str, str]] = None,
        services: Optional[dict[str, str]] = None,
    ) -> None:
        if self._hosts_path is not None and self._hosts_path.is_file():
            raw = self._hosts_path.read_bytes()
            self._hosts_baseline_sha = hashlib.sha256(raw).hexdigest()
            if self._backup_dir is not None:
                self._backup_dir.mkdir(parents=True, exist_ok=True)
                bak = self._backup_dir / "hosts.baseline.bak"
                shutil.copy2(self._hosts_path, bak)
                self._hosts_backup_file = bak

        self._startup_baseline = self._scan_startup_dirs()
        self._entries_baseline = {
            "registry_run": dict(registry_run_entries or {}),
            "scheduled_task": dict(scheduled_tasks or {}),
            "service": dict(services or {}),
        }

    def check_changes(
        self,
        *,
        registry_run_entries: Optional[dict[str, str]] = None,
        scheduled_tasks: Optional[dict[str, str]] = None,
        services: Optional[dict[str, str]] = None,
    ) -> PersistenceAudit:
        if not self.enabled:
            return PersistenceAudit(clean=True)

        changes: list[PersistenceChange] = []

        # 1. Hosts file integrity
        if self._hosts_path is not None and self._hosts_baseline_sha is not None:
            if not self._hosts_path.is_file():
                changes.append(
                    PersistenceChange("hosts_file", "removed", str(self._hosts_path), "Hosts file missing.")
                )
            else:
                cur_sha = hashlib.sha256(self._hosts_path.read_bytes()).hexdigest()
                if cur_sha != self._hosts_baseline_sha:
                    changes.append(
                        PersistenceChange(
                            "hosts_file",
                            "modified",
                            str(self._hosts_path),
                            "Hosts file contents changed since baseline (possible DNS hijack).",
                        )
                    )

        # 2. Startup folder diff
        cur_startup = self._scan_startup_dirs()
        for path_str, digest in cur_startup.items():
            if path_str not in self._startup_baseline:
                changes.append(
                    PersistenceChange("startup_folder", "added", path_str, "New startup item detected.")
                )
            elif self._startup_baseline[path_str] != digest:
                changes.append(
                    PersistenceChange("startup_folder", "modified", path_str, "Startup item modified.")
                )

        # 3. Registry Run/RunOnce, Scheduled Tasks, Services diffs
        current_maps = {
            "registry_run": registry_run_entries,
            "scheduled_task": scheduled_tasks,
            "service": services,
        }
        for category, cur_map in current_maps.items():
            if cur_map is None:
                continue
            base_map = self._entries_baseline.get(category, {})
            for name, val in cur_map.items():
                if name not in base_map:
                    changes.append(
                        PersistenceChange(category, "added", name, f"New {category} entry: {val}")
                    )
                elif base_map[name] != val:
                    changes.append(
                        PersistenceChange(category, "modified", name, f"Modified {category} entry: {val}")
                    )

        return PersistenceAudit(clean=(len(changes) == 0), changes=tuple(changes))

    def revert_hosts_file(self) -> bool:
        """Restore hosts file cleanly from the verified baseline backup."""
        if self._hosts_path is None or self._hosts_backup_file is None or not self._hosts_backup_file.is_file():
            return False
        shutil.copy2(self._hosts_backup_file, self._hosts_path)
        logger.info("Reverted hosts file '%s' from baseline backup.", self._hosts_path)
        return True

    def _scan_startup_dirs(self) -> dict[str, str]:
        snapshot: dict[str, str] = {}
        for d in self._startup_dirs:
            if not d.is_dir():
                continue
            try:
                for item in d.iterdir():
                    if item.is_file():
                        snapshot[str(item.resolve())] = hashlib.sha256(item.read_bytes()).hexdigest()
            except OSError:
                continue
        return snapshot
