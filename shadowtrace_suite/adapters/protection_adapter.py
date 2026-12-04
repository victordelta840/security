"""Thin ProtectionAdapter bridging existing ShadowTrace policy/audit routes + local shields."""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from ..config.schema import ProtectionConfig, SecurityLevel
from ..core.exceptions import AdapterConnectionError
from ..core.quarantine import QuarantineEntry, QuarantineManager
from .base import ShadowTraceHttpClient

logger = logging.getLogger("shadowtrace.adapters.protection")


@dataclass(slots=True)
class ShieldStatusSnapshot:
    """Thread-safe snapshot of real-time protection toggles and audit integrity."""

    security_level: SecurityLevel
    shields: dict[str, bool]
    active_shield_count: int
    total_shield_count: int
    audit_chain_valid: Optional[bool]
    backend_online: bool


class ProtectionAdapter:
    """Connects real-time shield controls, policy/audit endpoints, and safe quarantine."""

    def __init__(
        self,
        http_client: ShadowTraceHttpClient,
        protection_config: ProtectionConfig,
        quarantine_manager: QuarantineManager,
    ) -> None:
        self._http = http_client
        self._cfg = protection_config
        self._quarantine = quarantine_manager
        self._lock = threading.RLock()

    def get_shields_dict(self) -> dict[str, bool]:
        """Return shield map matching ShadowTrace's frontend/API shield keys."""
        with self._lock:
            return {
                "lockfileIntegrity": self._cfg.lockfile_integrity_shield,
                "installHookGuard": self._cfg.install_hook_guard,
                "typosquatShield": self._cfg.typosquat_shield,
                "workflowFirewall": self._cfg.workflow_firewall,
            }

    def set_shield(self, shield_key: str, enabled: bool) -> dict[str, bool]:
        """Toggle one of the 4 real-time protection shields safely."""
        mapping = {
            "lockfileIntegrity": "lockfile_integrity_shield",
            "installHookGuard": "install_hook_guard",
            "typosquatShield": "typosquat_shield",
            "workflowFirewall": "workflow_firewall",
        }
        attr = mapping.get(shield_key)
        if attr is None:
            raise ValueError(f"Unknown shield key: {shield_key!r}")
        with self._lock:
            setattr(self._cfg, attr, bool(enabled))
            logger.info("Real-time shield '%s' set to %s", shield_key, bool(enabled))
            return self.get_shields_dict()

    def get_policy(self) -> dict[str, Any]:
        """Fetch active ShadowTrace policy from GET /v1/policy."""
        return self._http.request_json("GET", "/v1/policy")

    def update_policy(self, policy_payload: dict[str, Any]) -> dict[str, Any]:
        """Update ShadowTrace thresholds via PUT /v1/policy."""
        return self._http.request_json("PUT", "/v1/policy", payload=policy_payload)

    def add_allowlist_entry(
        self,
        *,
        purl_pattern: str,
        owner: str,
        justification: str,
        expires_at: str,
    ) -> dict[str, Any]:
        """Add an allowlist exception via POST /v1/policy/allowlist."""
        return self._http.request_json(
            "POST",
            "/v1/policy/allowlist",
            payload={
                "purlPattern": purl_pattern,
                "owner": owner,
                "justification": justification,
                "expiresAt": expires_at,
            },
        )

    def verify_audit_chain(self) -> dict[str, Any]:
        """Verify SHA-256 hash-chained audit trail via GET /v1/audit/verify."""
        return self._http.request_json("GET", "/v1/audit/verify")

    def get_status_snapshot(self) -> ShieldStatusSnapshot:
        """Return combined local shield posture + backend SHA-256 audit status."""
        shields = self.get_shields_dict()
        active = sum(1 for v in shields.values() if v)
        audit_valid: Optional[bool] = None
        online = False
        try:
            res = self.verify_audit_chain()
            online = True
            verification = res.get("verification")
            if isinstance(verification, dict):
                audit_valid = bool(verification.get("valid", False))
        except AdapterConnectionError:
            online = False
        with self._lock:
            level = self._cfg.security_level
        return ShieldStatusSnapshot(
            security_level=level,
            shields=shields,
            active_shield_count=active,
            total_shield_count=len(shields),
            audit_chain_valid=audit_valid,
            backend_online=online,
        )

    def quarantine_file(
        self,
        target_path: str | Path,
        *,
        reason: str,
        confidence: float,
        confirmed: bool = False,
    ) -> QuarantineEntry:
        """Safely move a file into the reversible quarantine vault."""
        return self._quarantine.quarantine_file(
            target_path,
            reason=reason,
            confidence=confidence,
            confirmed=confirmed,
        )

    def restore_quarantined_file(
        self,
        quarantine_id: str,
        *,
        restore_to: Optional[str | Path] = None,
        overwrite: bool = False,
    ) -> Path:
        """Restore a file from the reversible quarantine vault with SHA-256 verification."""
        return self._quarantine.restore_file(
            quarantine_id,
            restore_to=restore_to,
            overwrite=overwrite,
        )

    def list_quarantined_files(self) -> list[QuarantineEntry]:
        """List all reversible items stored in the quarantine vault."""
        return self._quarantine.list_entries()
