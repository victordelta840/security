"""Task 9.3: Anti-Ransomware Guard — Behavior Burst Detection, Canary Decoys & Encrypted Rollback.

Features:
- Rolling behavior tracker detecting:
  1. Mass file modification/renaming within a short window
  2. Sudden Shannon entropy jump in written files (encryption signature)
  3. Suspicious ransomware extensions (.locked, .encrypted, .cry, .wcry, .enc)
  4. Rapid multi-folder touch across Protected Folders
- Hidden canary (decoy) files placed inside Protected Folders that trigger an immediate
  critical alert if modified, renamed, or deleted.
- Bounded temporary XOR-encrypted rollback snapshots for files modified inside Protected
  Folders (strict max total bytes + auto-cleanup) so files can be restored cleanly.
- Cross-platform process suspension hook (`suspend_process`) ready for user Terminate/Allow decision.
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
import secrets
import signal
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

logger = logging.getLogger("shadowtrace.hardening.anti_ransomware")

SUSPICIOUS_RANSOM_EXTENSIONS = frozenset(
    {
        ".locked",
        ".encrypted",
        ".enc",
        ".cry",
        ".crypt",
        ".wcry",
        ".wncry",
        ".lockbit",
        ".blackcat",
        ".ryuk",
        ".conti",
    }
)


def compute_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.0 .. 8.0)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 4)


@dataclass(frozen=True, slots=True)
class FileActivityEvent:
    """Observed file write/rename event from a process."""

    pid: int
    process_name: str
    path: str
    operation: str  # "modify" | "rename" | "delete"
    new_path: Optional[str] = None
    entropy_before: Optional[float] = None
    entropy_after: Optional[float] = None
    timestamp: float = field(default_factory=time.time)


@dataclass(frozen=True, slots=True)
class RansomwareAlert:
    """Alert emitted when ransomware-like behavior or canary tampering is detected."""

    triggered: bool
    pid: int
    process_name: str
    risk_score: float  # 0.0 .. 1.0
    reasons: tuple[str, ...]
    suspended: bool = False
    canary_hit: bool = False


class CanaryManager:
    """Manages hidden decoy (canary) files inside Protected Folders."""

    CANARY_FILENAME = ".shadowtrace_canary_decoy.txt"

    def __init__(self) -> None:
        self._canaries: dict[Path, str] = {}

    def deploy_in_folder(self, folder: str | Path) -> Path:
        folder_path = Path(folder).resolve()
        folder_path.mkdir(parents=True, exist_ok=True)
        canary_path = folder_path / self.CANARY_FILENAME
        token = f"SHADOWTRACE-CANARY-{secrets.token_hex(16)}\nDo not modify this protection decoy.\n"
        canary_path.write_text(token, encoding="utf-8")
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        self._canaries[canary_path] = digest
        return canary_path

    def check_all(self) -> list[str]:
        """Return list of tampered or deleted canary file paths."""
        compromised: list[str] = []
        for path, expected_sha in list(self._canaries.items()):
            if not path.exists():
                compromised.append(str(path))
                continue
            try:
                actual = hashlib.sha256(path.read_bytes()).hexdigest()
                if actual != expected_sha:
                    compromised.append(str(path))
            except OSError:
                compromised.append(str(path))
        return compromised


class EncryptedRollbackVault:
    """Bounded temporary encrypted backups for Protected Folders with auto-cleanup."""

    def __init__(
        self,
        vault_dir: str | Path,
        *,
        max_total_bytes: int = 50 * 1024 * 1024,
        max_file_bytes: int = 10 * 1024 * 1024,
    ) -> None:
        self._dir = Path(vault_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._max_total = max(1024, int(max_total_bytes))
        self._max_file = max(512, int(max_file_bytes))
        self._key = secrets.token_bytes(32)
        self._records: deque[tuple[str, Path, Path, int]] = deque()  # (id, orig, enc_path, size)
        self._total_bytes = 0
        self._lock = threading.RLock()

    @staticmethod
    def _xor_stream(data: bytes, key: bytes, nonce: bytes) -> bytes:
        out = bytearray(len(data))
        block_idx = 0
        offset = 0
        while offset < len(data):
            ks = hashlib.sha256(key + nonce + block_idx.to_bytes(4, "big")).digest()
            take = min(len(ks), len(data) - offset)
            for i in range(take):
                out[offset + i] = data[offset + i] ^ ks[i]
            offset += take
            block_idx += 1
        return bytes(out)

    def snapshot_file(self, source_path: str | Path) -> Optional[str]:
        src = Path(source_path).resolve()
        if not src.is_file():
            return None
        size = src.stat().st_size
        if size > self._max_file:
            return None
        raw = src.read_bytes()
        nonce = secrets.token_bytes(16)
        enc = nonce + self._xor_stream(raw, self._key, nonce)
        snap_id = f"rb-{secrets.token_hex(6)}"
        enc_path = self._dir / f"{snap_id}.stbak"

        with self._lock:
            while self._records and (self._total_bytes + len(enc)) > self._max_total:
                _old_id, _old_orig, old_enc, old_sz = self._records.popleft()
                self._total_bytes = max(0, self._total_bytes - old_sz)
                try:
                    old_enc.unlink(missing_ok=True)
                except OSError:
                    pass
            enc_path.write_bytes(enc)
            self._records.append((snap_id, src, enc_path, len(enc)))
            self._total_bytes += len(enc)
        return snap_id

    def restore_snapshot(self, snap_id: str, *, destination: Optional[str | Path] = None) -> Path:
        with self._lock:
            target_rec = next((r for r in self._records if r[0] == snap_id), None)
        if target_rec is None:
            raise FileNotFoundError(f"Rollback snapshot '{snap_id}' not found.")
        _sid, orig_path, enc_path, _sz = target_rec
        blob = enc_path.read_bytes()
        nonce, ciphertext = blob[:16], blob[16:]
        plain = self._xor_stream(ciphertext, self._key, nonce)
        dest = Path(destination).resolve() if destination is not None else orig_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(plain)
        return dest

    def cleanup_all(self) -> int:
        removed = 0
        with self._lock:
            while self._records:
                _sid, _orig, enc_path, _sz = self._records.popleft()
                try:
                    enc_path.unlink(missing_ok=True)
                    removed += 1
                except OSError:
                    pass
            self._total_bytes = 0
        return removed


class AntiRansomwareGuard:
    """Detects mass file encryption bursts, entropy spikes, canary touches, & suspicious renames."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        burst_window_sec: float = 10.0,
        mass_modify_threshold: int = 8,
        entropy_jump_threshold: float = 2.0,
        suspend_process_cb: Optional[Callable[[int], bool]] = None,
    ) -> None:
        self.enabled = enabled
        self._window = max(1.0, float(burst_window_sec))
        self._mass_threshold = max(3, int(mass_modify_threshold))
        self._entropy_jump = max(0.5, float(entropy_jump_threshold))
        self._suspend_cb = suspend_process_cb
        self._events_by_pid: dict[int, deque[FileActivityEvent]] = {}
        self._lock = threading.RLock()
        self.canaries = CanaryManager()

    def record_event(self, event: FileActivityEvent, *, auto_suspend: bool = True) -> RansomwareAlert:
        if not self.enabled:
            return RansomwareAlert(False, event.pid, event.process_name, 0.0, ())

        reasons: list[str] = []
        score = 0.0
        canary_hit = False

        # 1. Check decoy/canary integrity
        compromised_canaries = self.canaries.check_all()
        if compromised_canaries or CanaryManager.CANARY_FILENAME in event.path:
            canary_hit = True
            score = max(score, 0.98)
            reasons.append("Protected Folder canary decoy file was touched or altered.")

        # 2. Check suspicious ransomware extension on rename/write
        check_path = event.new_path or event.path
        ext = Path(check_path).suffix.lower()
        if ext in SUSPICIOUS_RANSOM_EXTENSIONS:
            score = max(score, 0.85)
            reasons.append(f"Suspicious ransomware extension detected ({ext}).")

        # 3. Check sudden Shannon entropy spike
        if event.entropy_before is not None and event.entropy_after is not None:
            jump = event.entropy_after - event.entropy_before
            if jump >= self._entropy_jump and event.entropy_after >= 7.2:
                score = max(score, 0.82)
                reasons.append(
                    f"High-entropy write spike ({event.entropy_before:.2f} -> {event.entropy_after:.2f} bits/byte)."
                )

        # 4. Track rolling per-PID burst count and multi-folder spread
        with self._lock:
            dq = self._events_by_pid.setdefault(event.pid, deque())
            dq.append(event)
            cutoff = event.timestamp - self._window
            while dq and dq[0].timestamp < cutoff:
                dq.popleft()
            burst_count = len(dq)
            folders_touched = {str(Path(e.path).parent) for e in dq}

        if burst_count >= self._mass_threshold:
            score = max(score, 0.90)
            reasons.append(f"Mass file modification burst ({burst_count} files in {int(self._window)}s).")
        if len(folders_touched) >= 3 and burst_count >= 5:
            score = max(score, 0.88)
            reasons.append(f"Rapid writes across {len(folders_touched)} distinct folders.")

        triggered = score >= 0.75
        suspended = False
        if triggered and auto_suspend:
            suspended = self._try_suspend(event.pid)
            logger.warning(
                "Anti-ransomware alert PID=%d (%s) score=%.2f suspended=%s reasons=%s",
                event.pid,
                event.process_name,
                score,
                suspended,
                reasons,
            )

        return RansomwareAlert(
            triggered=triggered,
            pid=event.pid,
            process_name=event.process_name,
            risk_score=round(score, 4),
            reasons=tuple(reasons),
            suspended=suspended,
            canary_hit=canary_hit,
        )

    def _try_suspend(self, pid: int) -> bool:
        if self._suspend_cb is not None:
            try:
                return bool(self._suspend_cb(pid))
            except OSError:
                return False
        # Safe POSIX SIGSTOP fallback (never kill/suspend our own PID!)
        if pid <= 1 or pid == os.getpid():
            return False
        if hasattr(signal, "SIGSTOP"):
            try:
                os.kill(pid, signal.SIGSTOP)
                return True
            except OSError:
                return False
        return False
