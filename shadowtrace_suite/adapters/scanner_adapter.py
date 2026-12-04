"""Thin ScannerAdapter bridging existing ShadowTrace scan APIs + safe local streaming scans.

Key guarantees:
- Existing ShadowTrace `server.ts` and `src/engine/*` remain 100% untouched.
- Never executes or opens target files for writing; reads strictly in binary chunks.
- Enforces max file size, per-file timeout, pause/resume, and cancel controls.
- Works in Safe Mode (offline heuristic + EICAR + corrupted-header detection) even
  when the HTTP server or internet is unavailable.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from ..config.schema import ScannerConfig
from ..core.exceptions import (
    AdapterConnectionError,
    FileLockedError,
    PathValidationError,
    ScanAbortedError,
    ScanTimeoutError,
    SystemPathBlockedError,
)
from ..core.path_guard import PathGuard, to_os_readable_path
from .base import ShadowTraceHttpClient

logger = logging.getLogger("shadowtrace.adapters.scanner")

# Standard, completely harmless EICAR antivirus test signature (split to avoid static FP on source).
_EICAR_PREFIX = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
_EICAR_SUFFIX = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
EICAR_SIGNATURE = _EICAR_PREFIX + _EICAR_SUFFIX

_TEXT_SAMPLE_LIMIT_BYTES = 256 * 1024  # Cap text preview sent to backend to prevent RAM bloat


class ScanControl:
    """Thread-safe pause, resume, and cancel controller shared with worker threads."""

    def __init__(self) -> None:
        self._cancel = threading.Event()
        self._unpaused = threading.Event()
        self._unpaused.set()

    def pause(self) -> None:
        self._unpaused.clear()

    def resume(self) -> None:
        self._unpaused.set()

    def cancel(self) -> None:
        self._cancel.set()
        self._unpaused.set()  # Wake any paused worker immediately so it can exit cleanly.

    @property
    def is_canceled(self) -> bool:
        return self._cancel.is_set()

    @property
    def is_paused(self) -> bool:
        return not self._unpaused.is_set()

    def checkpoint(self) -> None:
        """Block while paused and raise ScanAbortedError if canceled."""
        while not self._unpaused.is_set():
            if self._cancel.is_set():
                raise ScanAbortedError("Scan was canceled by user.")
            self._unpaused.wait(timeout=0.1)
        if self._cancel.is_set():
            raise ScanAbortedError("Scan was canceled by user.")


@dataclass(slots=True)
class ScanProgressEvent:
    """Progress snapshot emitted safely via callback/queue to GUI or CLI."""

    current_file: str
    scanned_count: int
    total_count: int
    threats_found: int
    skipped_count: int


@dataclass(slots=True)
class FileScanVerdict:
    """Normalized static scan verdict for a single file."""

    path: str
    sha256: str
    size_bytes: int
    decision: str  # ALLOW | WARN | BLOCK | SKIPPED | ERROR
    risk_score: float  # [0.0, 1.0]
    reasons: list[str] = field(default_factory=list)
    corrupted: bool = False
    safe_mode_used: bool = False
    backend_scan_id: Optional[str] = None
    duration_ms: int = 0


def _detect_corrupted_structure(path: Path, header: bytes, tail: bytes, size_bytes: int) -> Optional[str]:
    """Static check for deliberately truncated/corrupted common file formats."""
    ext = path.suffix.lower()
    if size_bytes == 0:
        return None
    if ext == ".zip":
        if not header.startswith(b"PK\x03\x04") and not header.startswith(b"PK\x05\x06"):
            return "Corrupted ZIP header (missing PK signature)"
        if b"PK\x05\x06" not in tail:
            return "Truncated ZIP archive (missing End-Of-Central-Directory marker)"
    elif ext == ".pdf":
        if not header.startswith(b"%PDF-"):
            return "Corrupted PDF header (missing %PDF- signature)"
        if b"%%EOF" not in tail:
            return "Truncated PDF document (missing %%EOF trailer)"
    elif ext == ".png":
        if not header.startswith(b"\x89PNG\r\n\x1a\n"):
            return "Corrupted PNG signature"
        if b"IEND" not in tail:
            return "Truncated PNG image (missing IEND chunk)"
    elif ext == ".json" and size_bytes <= _TEXT_SAMPLE_LIMIT_BYTES:
        try:
            json.loads(header.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return "Malformed or truncated JSON file"
    return None


def _infer_scan_mode_and_ecosystem(path: Path) -> tuple[str, str]:
    """Map a file name to ShadowTrace's real POST /v1/scans mode and ecosystem."""
    name = path.name.lower()
    if name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
        return "lockfile-diff", "npm"
    if name in ("requirements.txt", "poetry.lock", "pipfile.lock"):
        return "lockfile-diff", "pypi"
    if path.suffix.lower() in (".yml", ".yaml") and "workflow" in str(path).lower():
        return "workflow-yaml", "github-actions"
    if path.suffix.lower() == ".py":
        return "source-snippet", "pypi"
    return "source-snippet", "npm"


class ScannerAdapter:
    """Thin adapter wrapping ShadowTrace's existing scan endpoints + chunked static scanner."""

    def __init__(
        self,
        http_client: ShadowTraceHttpClient,
        scanner_config: ScannerConfig,
        path_guard: PathGuard,
        *,
        safe_mode: bool = False,
    ) -> None:
        self._http = http_client
        self._cfg = scanner_config
        self._guard = path_guard
        self._safe_mode = safe_mode
        self._lock = threading.RLock()

    def list_backend_scans(self) -> list[dict[str, Any]]:
        """Fetch existing scan records from GET /v1/scans."""
        data = self._http.request_json("GET", "/v1/scans")
        scans = data.get("scans", [])
        return scans if isinstance(scans, list) else []

    def get_backend_scan(self, scan_id: str) -> dict[str, Any]:
        """Fetch a single scan dossier from GET /v1/scans/:id."""
        clean_id = scan_id.strip()
        if not clean_id or "/" in clean_id or ".." in clean_id:
            raise PathValidationError("Invalid scan ID.")
        data = self._http.request_json("GET", f"/v1/scans/{clean_id}")
        scan = data.get("scan")
        if not isinstance(scan, dict):
            raise AdapterConnectionError(f"Scan '{clean_id}' not found.")
        return scan

    def reevaluate_all_scans(self) -> dict[str, Any]:
        """Invoke POST /v1/scans/reevaluate-all on the untouched ShadowTrace server."""
        return self._http.request_json("POST", "/v1/scans/reevaluate-all", payload={})

    def scan_file(
        self,
        target_path: str | Path,
        *,
        control: Optional[ScanControl] = None,
        use_backend: bool = True,
        override_system_guard: Optional[bool] = None,
    ) -> FileScanVerdict:
        """Statically stream-scan a single file with memory, timeout, and safety guards."""
        started = time.monotonic()
        ctrl = control or ScanControl()
        ctrl.checkpoint()

        try:
            resolved = self._guard.assert_allowed_for_action(
                target_path,
                action="scan",
                must_exist=True,
                override_system_guard=override_system_guard,
            )
        except (SystemPathBlockedError, PathValidationError, FileNotFoundError) as exc:
            logger.warning("Path rejected for scan (%s): %s", target_path, exc)
            return FileScanVerdict(
                path=str(target_path),
                sha256="",
                size_bytes=0,
                decision="SKIPPED",
                risk_score=0.0,
                reasons=[str(exc)],
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        if self._guard.is_excluded(resolved):
            return FileScanVerdict(
                path=str(resolved),
                sha256="",
                size_bytes=0,
                decision="SKIPPED",
                risk_score=0.0,
                reasons=["Matched user whitelist/exclusion policy."],
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        os_path = to_os_readable_path(resolved)
        try:
            stat = os.stat(os_path)
        except (PermissionError, FileNotFoundError, OSError) as exc:
            logger.warning("Cannot stat file %s: %s", resolved, exc)
            return FileScanVerdict(
                path=str(resolved),
                sha256="",
                size_bytes=0,
                decision="ERROR",
                risk_score=0.0,
                reasons=[f"Unable to access file: {exc}"],
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        max_bytes = self._cfg.max_file_size_mb * 1024 * 1024
        if stat.st_size > max_bytes:
            return FileScanVerdict(
                path=str(resolved),
                sha256="",
                size_bytes=stat.st_size,
                decision="SKIPPED",
                risk_score=0.0,
                reasons=[
                    f"File exceeds max_file_size_mb limit ({self._cfg.max_file_size_mb} MB)."
                ],
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        # Stream in bounded chunks — never load whole large files into RAM.
        hasher = hashlib.sha256()
        eicar_found = False
        overlap = b""
        sample_chunks: list[bytes] = []
        sample_len = 0
        tail_window = b""
        deadline = started + self._cfg.per_file_timeout_sec

        try:
            with open(os_path, "rb") as fh:
                while True:
                    ctrl.checkpoint()
                    if time.monotonic() > deadline:
                        raise ScanTimeoutError(
                            f"Scan timed out after {self._cfg.per_file_timeout_sec:.1f}s for '{resolved.name}'."
                        )
                    chunk = fh.read(self._cfg.chunk_size_bytes)
                    if not chunk:
                        break
                    hasher.update(chunk)

                    # Rolling window check so EICAR is detected even across chunk boundaries.
                    search_buf = overlap + chunk
                    if EICAR_SIGNATURE in search_buf:
                        eicar_found = True
                    overlap = search_buf[-len(EICAR_SIGNATURE) :]

                    if sample_len < _TEXT_SAMPLE_LIMIT_BYTES:
                        take = min(len(chunk), _TEXT_SAMPLE_LIMIT_BYTES - sample_len)
                        sample_chunks.append(chunk[:take])
                        sample_len += take

                    tail_window = (tail_window + chunk)[-4096:]
        except ScanAbortedError:
            raise
        except ScanTimeoutError as exc:
            logger.warning("%s", exc)
            return FileScanVerdict(
                path=str(resolved),
                sha256="",
                size_bytes=stat.st_size,
                decision="SKIPPED",
                risk_score=0.0,
                reasons=[exc.user_message],
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        except PermissionError as exc:
            locked = FileLockedError(
                f"File '{resolved.name}' is locked or permission was denied.",
                technical_detail=str(exc),
            )
            logger.warning("%s", locked)
            return FileScanVerdict(
                path=str(resolved),
                sha256="",
                size_bytes=stat.st_size,
                decision="ERROR",
                risk_score=0.0,
                reasons=[locked.user_message],
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        except OSError as exc:
            logger.warning("I/O error reading %s: %s", resolved, exc)
            return FileScanVerdict(
                path=str(resolved),
                sha256="",
                size_bytes=stat.st_size,
                decision="ERROR",
                risk_score=0.0,
                reasons=[f"I/O read error: {exc}"],
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        sha256 = hasher.hexdigest()
        sample_bytes = b"".join(sample_chunks)
        corrupt_reason = _detect_corrupted_structure(resolved, sample_bytes, tail_window, stat.st_size)

        if eicar_found:
            return FileScanVerdict(
                path=str(resolved),
                sha256=sha256,
                size_bytes=stat.st_size,
                decision="BLOCK",
                risk_score=1.0,
                reasons=["Detected standard EICAR antivirus test signature."],
                corrupted=corrupt_reason is not None,
                safe_mode_used=self._safe_mode or not use_backend,
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        if corrupt_reason is not None:
            return FileScanVerdict(
                path=str(resolved),
                sha256=sha256,
                size_bytes=stat.st_size,
                decision="WARN",
                risk_score=0.55,
                reasons=[corrupt_reason],
                corrupted=True,
                safe_mode_used=True,
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        # Forward bounded UTF-8 source/lockfile/workflow content to the untouched ShadowTrace API.
        if use_backend and not self._safe_mode and sample_bytes and b"\x00" not in sample_bytes[:4096]:
            text_sample = sample_bytes.decode("utf-8", errors="replace").strip()
            if text_sample:
                mode, ecosystem = _infer_scan_mode_and_ecosystem(resolved)
                try:
                    resp = self._http.request_json(
                        "POST",
                        "/v1/scans",
                        payload={
                            "projectName": resolved.parent.name or "local-target",
                            "moduleName": resolved.name,
                            "prTitle": f"Desktop static scan: {resolved.name}",
                            "ecosystem": ecosystem,
                            "mode": mode,
                            "headContent": text_sample,
                            "packageName": resolved.stem,
                            "criticality": 4,
                            "internetFacing": False,
                            "handlesSecrets": False,
                        },
                    )
                    scan_obj = resp.get("scan")
                    if isinstance(scan_obj, dict):
                        return FileScanVerdict(
                            path=str(resolved),
                            sha256=sha256,
                            size_bytes=stat.st_size,
                            decision=str(scan_obj.get("decision", "ALLOW")),
                            risk_score=float(scan_obj.get("maxPMalicious", 0.0)),
                            reasons=[
                                str(r) for r in scan_obj.get("remediationSummary", [])
                            ],
                            corrupted=False,
                            safe_mode_used=False,
                            backend_scan_id=str(scan_obj.get("id", "")) or None,
                            duration_ms=int((time.monotonic() - started) * 1000),
                        )
                except AdapterConnectionError as exc:
                    logger.info(
                        "Backend offline during scan of %s; falling back to local safe-mode heuristics (%s).",
                        resolved.name,
                        exc.user_message,
                    )

        # Offline Safe-Mode static heuristic check (zero external deps, read-only).
        lower_sample = sample_bytes.decode("utf-8", errors="ignore").lower()
        reasons: list[str] = []
        score = 0.05
        if "curl " in lower_sample and "| bash" in lower_sample:
            reasons.append("Safe-Mode heuristic: piped shell download ('curl ... | bash').")
            score = max(score, 0.85)
        if "child_process" in lower_sample and ("exec(" in lower_sample or "spawn(" in lower_sample):
            reasons.append("Safe-Mode heuristic: dynamic child_process execution detected.")
            score = max(score, 0.65)
        if "eval(" in lower_sample and ("atob(" in lower_sample or "frombase64" in lower_sample):
            reasons.append("Safe-Mode heuristic: obfuscated base64 eval payload detected.")
            score = max(score, 0.80)

        decision = "BLOCK" if score >= 0.80 else ("WARN" if score >= 0.45 else "ALLOW")
        return FileScanVerdict(
            path=str(resolved),
            sha256=sha256,
            size_bytes=stat.st_size,
            decision=decision,
            risk_score=round(score, 4),
            reasons=reasons or ["Static safe-mode scan completed with no threats detected."],
            corrupted=False,
            safe_mode_used=True,
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    def scan_directory(
        self,
        directory_path: str | Path,
        *,
        control: Optional[ScanControl] = None,
        on_progress: Optional[Callable[[ScanProgressEvent], None]] = None,
        use_backend: bool = True,
        override_system_guard: Optional[bool] = None,
    ) -> list[FileScanVerdict]:
        """Walk a directory safely and scan files with pause/resume/cancel & progress events."""
        ctrl = control or ScanControl()
        root = self._guard.assert_allowed_for_action(
            directory_path,
            action="scan",
            must_exist=True,
            override_system_guard=override_system_guard,
        )
        if not root.is_dir():
            return [
                self.scan_file(
                    root,
                    control=ctrl,
                    use_backend=use_backend,
                    override_system_guard=override_system_guard,
                )
            ]

        targets: list[Path] = []
        for dirpath, _dirnames, filenames in os.walk(to_os_readable_path(root)):
            ctrl.checkpoint()
            for fname in filenames:
                targets.append(Path(dirpath) / fname)

        verdicts: list[FileScanVerdict] = []
        threats = 0
        skipped = 0
        total = len(targets)

        for idx, file_path in enumerate(targets, start=1):
            ctrl.checkpoint()
            verdict = self.scan_file(
                file_path,
                control=ctrl,
                use_backend=use_backend,
                override_system_guard=override_system_guard,
            )
            verdicts.append(verdict)
            if verdict.decision in ("BLOCK", "WARN"):
                threats += 1
            elif verdict.decision == "SKIPPED":
                skipped += 1
            if on_progress is not None:
                on_progress(
                    ScanProgressEvent(
                        current_file=str(file_path),
                        scanned_count=idx,
                        total_count=total,
                        threats_found=threats,
                        skipped_count=skipped,
                    )
                )
        return verdicts
