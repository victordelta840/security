"""Safe, reversible quarantine vault for ShadowTrace Suite.

Never permanently deletes user files directly:
- Streams files in chunks into a non-executable `.stq` payload obfuscated with a
  SHA-256 counter-mode keystream derived from an env/vault key (never hardcoded).
- Records JSON metadata (`.meta.json`) with original path, SHA-256 digest,
  timestamp, reason, and confidence score so any file can be restored cleanly.
- Enforces user confirmation and false-positive high-confidence thresholds.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import threading
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from ..config.schema import ProtectionConfig, QuarantineConfig
from .exceptions import (
    FileLockedError,
    QuarantineConfirmationRequiredError,
    QuarantineError,
)
from .path_guard import PathGuard, to_os_readable_path

logger = logging.getLogger("shadowtrace.quarantine")

_VAULT_MAGIC = b"STQV1\x00\x00\x00"
_CHUNK_BYTES = 65_536


@dataclass(slots=True)
class QuarantineEntry:
    """Metadata describing a single safely quarantined file."""

    quarantine_id: str
    original_path: str
    original_sha256: str
    size_bytes: int
    quarantined_at: str
    reason: str
    confidence: float
    salt_hex: str
    payload_filename: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> QuarantineEntry:
        return cls(
            quarantine_id=str(data["quarantine_id"]),
            original_path=str(data["original_path"]),
            original_sha256=str(data["original_sha256"]),
            size_bytes=int(data["size_bytes"]),  # type: ignore[arg-type]
            quarantined_at=str(data["quarantined_at"]),
            reason=str(data["reason"]),
            confidence=float(data["confidence"]),  # type: ignore[arg-type]
            salt_hex=str(data["salt_hex"]),
            payload_filename=str(data["payload_filename"]),
        )


def _xor_keystream(chunk: bytes, key: bytes, salt: bytes, block_counter: int) -> tuple[bytes, int]:
    """Reversibly transform a chunk using a SHA-256 counter-mode keystream."""
    out = bytearray(len(chunk))
    offset = 0
    counter = block_counter
    while offset < len(chunk):
        digest = hashlib.sha256(key + salt + counter.to_bytes(8, "big")).digest()
        take = min(len(digest), len(chunk) - offset)
        for i in range(take):
            out[offset + i] = chunk[offset + i] ^ digest[i]
        offset += take
        counter += 1
    return bytes(out), counter


class QuarantineManager:
    """Thread-safe reversible quarantine storage with confirmation guards."""

    def __init__(
        self,
        quarantine_config: QuarantineConfig,
        protection_config: ProtectionConfig,
        path_guard: PathGuard,
    ) -> None:
        self._qcfg = quarantine_config
        self._pcfg = protection_config
        self._guard = path_guard
        self._vault_dir = Path(quarantine_config.quarantine_dir).expanduser().resolve(strict=False)
        self._lock = threading.RLock()

    @property
    def vault_dir(self) -> Path:
        return self._vault_dir

    def _ensure_vault_dir(self) -> None:
        self._vault_dir.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(self._vault_dir, 0o700)
            except OSError:
                pass

    def _load_or_create_vault_key(self) -> bytes:
        """Read quarantine key from SHADOWTRACE_QUARANTINE_KEY env var or per-vault key file."""
        env_key = os.environ.get("SHADOWTRACE_QUARANTINE_KEY", "").strip()
        if env_key:
            return hashlib.sha256(env_key.encode("utf-8")).digest()

        self._ensure_vault_dir()
        key_file = self._vault_dir / ".vault.key"
        if key_file.exists():
            return bytes.fromhex(key_file.read_text(encoding="utf-8").strip())

        raw_key = secrets.token_bytes(32)
        key_file.write_text(raw_key.hex(), encoding="utf-8")
        if os.name != "nt":
            try:
                os.chmod(key_file, 0o600)
            except OSError:
                pass
        return raw_key

    def quarantine_file(
        self,
        target_path: str | Path,
        *,
        reason: str,
        confidence: float,
        confirmed: bool = False,
        override_system_guard: bool = False,
    ) -> QuarantineEntry:
        """Move a suspicious file into the protected quarantine vault with metadata.

        Args:
            target_path: File to quarantine (validated against system-path and exclusion guards).
            reason: Human-readable reason for quarantine.
            confidence: Detection confidence in [0.0, 1.0].
            confirmed: True when the user explicitly approved the action.
            override_system_guard: Must stay False unless explicitly approved by user.
        """
        with self._lock:
            resolved = self._guard.assert_allowed_for_action(
                target_path,
                action="quarantine",
                must_exist=True,
                override_system_guard=override_system_guard,
            )
            if self._guard.is_excluded(resolved):
                raise QuarantineError(
                    f"File '{resolved.name}' is in the whitelist/exclusion list and will not be quarantined."
                )

            if not confirmed:
                if (
                    self._pcfg.require_quarantine_confirmation
                    or confidence < self._pcfg.auto_quarantine_min_confidence
                ):
                    raise QuarantineConfirmationRequiredError(
                        f"User confirmation required before quarantining '{resolved.name}' "
                        f"(confidence {confidence:.2f} < auto threshold {self._pcfg.auto_quarantine_min_confidence:.2f})."
                    )

            os_source = to_os_readable_path(resolved)
            if not os.path.isfile(os_source):
                raise QuarantineError(f"Only regular files can be quarantined: '{resolved}'.")

            self._ensure_vault_dir()
            vault_key = self._load_or_create_vault_key()
            qid = f"q-{uuid.uuid4().hex[:12]}"
            salt = secrets.token_bytes(16)
            payload_name = f"{qid}.stq"
            payload_path = self._vault_dir / payload_name
            meta_path = self._vault_dir / f"{qid}.meta.json"

            hasher = hashlib.sha256()
            total_bytes = 0
            counter = 0

            try:
                with open(os_source, "rb") as src_fh, open(payload_path, "wb") as dst_fh:
                    dst_fh.write(_VAULT_MAGIC)
                    while True:
                        chunk = src_fh.read(_CHUNK_BYTES)
                        if not chunk:
                            break
                        hasher.update(chunk)
                        total_bytes += len(chunk)
                        transformed, counter = _xor_keystream(chunk, vault_key, salt, counter)
                        dst_fh.write(transformed)
            except PermissionError as exc:
                self._cleanup_partial(payload_path, meta_path)
                raise FileLockedError(
                    f"Cannot quarantine '{resolved.name}' because access was denied or the file is in use.",
                    technical_detail=str(exc),
                ) from exc
            except OSError as exc:
                self._cleanup_partial(payload_path, meta_path)
                raise QuarantineError(
                    f"Failed to copy '{resolved.name}' into quarantine safely.",
                    technical_detail=str(exc),
                ) from exc

            entry = QuarantineEntry(
                quarantine_id=qid,
                original_path=str(resolved),
                original_sha256=hasher.hexdigest(),
                size_bytes=total_bytes,
                quarantined_at=datetime.now(timezone.utc).isoformat(),
                reason=reason.strip() or "Policy threat match",
                confidence=round(max(0.0, min(1.0, float(confidence))), 4),
                salt_hex=salt.hex(),
                payload_filename=payload_name,
            )

            try:
                tmp_meta = self._vault_dir / f"{qid}.meta.json.tmp"
                tmp_meta.write_text(json.dumps(entry.to_dict(), indent=2), encoding="utf-8")
                os.replace(tmp_meta, meta_path)
                # Only unlink original AFTER both encrypted payload and metadata are safely written.
                os.unlink(os_source)
            except PermissionError as exc:
                self._cleanup_partial(payload_path, meta_path)
                raise FileLockedError(
                    f"Original file '{resolved.name}' is locked by another process; quarantine aborted safely.",
                    technical_detail=str(exc),
                ) from exc
            except OSError as exc:
                self._cleanup_partial(payload_path, meta_path)
                raise QuarantineError(
                    f"Quarantine commit failed for '{resolved.name}'; original file left untouched.",
                    technical_detail=str(exc),
                ) from exc

            logger.info(
                "Quarantined file id=%s sha256=%s size=%d reason=%s",
                entry.quarantine_id,
                entry.original_sha256[:12],
                entry.size_bytes,
                entry.reason,
            )
            return entry

    def list_entries(self) -> list[QuarantineEntry]:
        """Return all valid quarantine metadata entries sorted newest-first."""
        with self._lock:
            if not self._vault_dir.exists():
                return []
            entries: list[QuarantineEntry] = []
            for meta_file in sorted(self._vault_dir.glob("*.meta.json")):
                try:
                    raw = json.loads(meta_file.read_text(encoding="utf-8"))
                    entries.append(QuarantineEntry.from_dict(raw))
                except (json.JSONDecodeError, KeyError, TypeError, ValueError, OSError) as exc:
                    logger.warning("Skipping corrupt quarantine metadata %s: %s", meta_file.name, exc)
            entries.sort(key=lambda e: e.quarantined_at, reverse=True)
            return entries

    def restore_file(
        self,
        quarantine_id: str,
        *,
        restore_to: Optional[str | Path] = None,
        overwrite: bool = False,
    ) -> Path:
        """Restore a quarantined file to its original or chosen path with SHA-256 verification."""
        with self._lock:
            clean_id = quarantine_id.strip()
            if not clean_id or "/" in clean_id or "\\" in clean_id or ".." in clean_id:
                raise QuarantineError("Invalid quarantine identifier.")

            meta_path = self._vault_dir / f"{clean_id}.meta.json"
            if not meta_path.exists():
                raise FileNotFoundError(f"Quarantine record '{clean_id}' does not exist.")

            try:
                entry = QuarantineEntry.from_dict(json.loads(meta_path.read_text(encoding="utf-8")))
            except (json.JSONDecodeError, KeyError, TypeError, ValueError, OSError) as exc:
                raise QuarantineError(
                    f"Quarantine metadata for '{clean_id}' is corrupted.",
                    technical_detail=str(exc),
                ) from exc

            payload_path = self._vault_dir / entry.payload_filename
            if not payload_path.exists():
                raise FileNotFoundError(f"Quarantine payload missing for '{clean_id}'.")

            destination = (
                self._guard.sanitize_path(restore_to)
                if restore_to is not None
                else self._guard.sanitize_path(entry.original_path)
            )
            os_dest = to_os_readable_path(destination)
            if os.path.exists(os_dest) and not overwrite:
                raise QuarantineError(
                    f"Destination '{destination}' already exists. Pass overwrite=True or pick another path."
                )

            vault_key = self._load_or_create_vault_key()
            salt = bytes.fromhex(entry.salt_hex)
            hasher = hashlib.sha256()
            counter = 0

            destination.parent.mkdir(parents=True, exist_ok=True)
            tmp_dest = destination.with_name(f".{destination.name}.restore.tmp")
            os_tmp = to_os_readable_path(tmp_dest)

            try:
                with open(payload_path, "rb") as src_fh, open(os_tmp, "wb") as dst_fh:
                    magic = src_fh.read(len(_VAULT_MAGIC))
                    if magic != _VAULT_MAGIC:
                        raise QuarantineError("Quarantine payload header is invalid or tampered.")
                    while True:
                        chunk = src_fh.read(_CHUNK_BYTES)
                        if not chunk:
                            break
                        restored, counter = _xor_keystream(chunk, vault_key, salt, counter)
                        hasher.update(restored)
                        dst_fh.write(restored)

                if hasher.hexdigest() != entry.original_sha256:
                    raise QuarantineError(
                        "Integrity check failed during restore (SHA-256 mismatch); vault item preserved."
                    )

                os.replace(os_tmp, os_dest)
            except (PermissionError, OSError, QuarantineError) as exc:
                self._cleanup_partial(tmp_dest)
                if isinstance(exc, QuarantineError):
                    raise
                raise QuarantineError(
                    f"Failed to restore '{clean_id}' to '{destination}'.",
                    technical_detail=str(exc),
                ) from exc

            self._cleanup_partial(payload_path, meta_path)
            logger.info("Restored quarantined file id=%s -> %s", clean_id, destination)
            return destination

    @staticmethod
    def _cleanup_partial(*paths: Path) -> None:
        for path in paths:
            try:
                if path.exists():
                    path.unlink()
            except OSError:
                pass
