"""Task 9.9: Secure Signed Updates with HTTPS TLS Validation, Self-Test & Automatic Rollback.

Guarantees:
- Only accepts HTTPS URLs with verified TLS certificates (`ssl.create_default_context()`).
- Verifies HMAC-SHA256 signature on every definition/model update bundle BEFORE applying.
- Runs an automated post-apply self-test; if the self-test fails, atomically rolls back
  to the previous known-good version and records the rollback in version history.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import shutil
import ssl
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from ..core.exceptions import ShadowTraceError

logger = logging.getLogger("shadowtrace.hardening.secure_updater")


class UpdateVerificationError(ShadowTraceError):
    """Raised when an update bundle fails signature, HTTPS, or self-test validation."""


@dataclass(frozen=True, slots=True)
class UpdateRecord:
    version: str
    applied_at: str
    sha256: str
    status: str  # "applied" | "rolled_back"
    note: str = ""


class SecureUpdater:
    """Applies signed definition/model updates with self-test & automatic rollback."""

    def __init__(
        self,
        store_dir: str | Path,
        *,
        verification_secret: str,
        enabled: bool = True,
        auto_update: bool = True,
    ) -> None:
        self._dir = Path(store_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._active_file = self._dir / "active_definitions.json"
        self._backup_file = self._dir / "previous_definitions.json"
        self._history_file = self._dir / "update_history.json"
        self._secret = verification_secret.encode("utf-8")
        self.enabled = enabled
        self.auto_update = auto_update

        if not self._active_file.exists():
            initial = {"version": "1.0.0", "signatures": ["EICAR-STANDARD-ANTIVIRUS-TEST-FILE"]}
            self._write_atomic(self._active_file, json.dumps(initial, indent=2))

    @staticmethod
    def sign_bundle(payload: dict[str, Any], secret: str) -> dict[str, Any]:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        return {
            "payload": payload,
            "signature_hmac_sha256": sig,
        }

    def get_active_version(self) -> str:
        try:
            data = json.loads(self._active_file.read_text(encoding="utf-8"))
            return str(data.get("version", "1.0.0"))
        except (json.JSONDecodeError, OSError):
            return "unknown"

    def get_history(self) -> list[UpdateRecord]:
        if not self._history_file.exists():
            return []
        try:
            raw = json.loads(self._history_file.read_text(encoding="utf-8"))
            return [UpdateRecord(**r) for r in raw if isinstance(r, dict)]
        except (json.JSONDecodeError, TypeError, OSError):
            return []

    def fetch_signed_bundle_https(self, url: str, *, timeout_sec: float = 10.0) -> dict[str, Any]:
        """Download an update bundle strictly over HTTPS with verified TLS certificates."""
        if not url.lower().startswith("https://"):
            raise UpdateVerificationError("Insecure update URL rejected: HTTPS with TLS certificate validation is required.")
        ctx = ssl.create_default_context()
        req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
        with urllib.request.urlopen(req, timeout=timeout_sec, context=ctx) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def apply_signed_bundle(
        self,
        bundle: dict[str, Any],
        *,
        self_test_fn: Optional[Callable[[dict[str, Any]], bool]] = None,
    ) -> UpdateRecord:
        """Verify HMAC signature, apply atomically, run self-test, and auto-rollback on failure."""
        if not self.enabled:
            raise UpdateVerificationError("Secure updater is disabled.")
        if not isinstance(bundle, dict) or "payload" not in bundle or "signature_hmac_sha256" not in bundle:
            raise UpdateVerificationError("Malformed update bundle.")

        payload = bundle["payload"]
        provided_sig = str(bundle["signature_hmac_sha256"])
        if not isinstance(payload, dict) or not payload.get("version"):
            raise UpdateVerificationError("Update payload missing version metadata.")

        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected_sig = hmac.new(self._secret, canonical, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(provided_sig, expected_sig):
            raise UpdateVerificationError("Update signature verification failed! Rejecting untrusted update.")

        version = str(payload["version"])
        digest = hashlib.sha256(canonical).hexdigest()

        # Backup current active version before applying
        if self._active_file.exists():
            shutil.copy2(self._active_file, self._backup_file)

        self._write_atomic(self._active_file, json.dumps(payload, indent=2))

        # Post-apply self-test
        passed = True
        if self_test_fn is not None:
            try:
                passed = bool(self_test_fn(payload))
            except (RuntimeError, ValueError, OSError):
                passed = False
        else:
            passed = isinstance(payload.get("signatures"), list) and len(payload["signatures"]) > 0

        now_iso = datetime.now(timezone.utc).isoformat()
        if not passed:
            self.rollback_last()
            rec = UpdateRecord(
                version=version,
                applied_at=now_iso,
                sha256=digest,
                status="rolled_back",
                note="Post-update self-test failed; automatically rolled back to previous known-good version.",
            )
            self._append_history(rec)
            logger.warning("Update v%s failed self-test; rolled back cleanly.", version)
            raise UpdateVerificationError(rec.note)

        rec = UpdateRecord(
            version=version,
            applied_at=now_iso,
            sha256=digest,
            status="applied",
            note="Signature verified and self-test passed.",
        )
        self._append_history(rec)
        logger.info("Applied verified ShadowTrace update v%s.", version)
        return rec

    def rollback_last(self) -> bool:
        if not self._backup_file.exists():
            return False
        shutil.copy2(self._backup_file, self._active_file)
        return True

    def _append_history(self, rec: UpdateRecord) -> None:
        hist = [asdict(r) for r in self.get_history()]
        hist.append(asdict(rec))
        self._write_atomic(self._history_file, json.dumps(hist[-50:], indent=2))

    @staticmethod
    def _write_atomic(target: Path, content: str) -> None:
        tmp = target.with_name(f"{target.name}.tmp")
        tmp.write_text(content + "\n", encoding="utf-8")
        os.replace(tmp, target)
