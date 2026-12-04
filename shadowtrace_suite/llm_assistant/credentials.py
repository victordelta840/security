"""Secure Anthropic API key storage via environment variable or OS keychain (`keyring==25.4.1`).

Never hardcodes API keys, never writes keys to config/JSON files, and never logs keys.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Any, Optional

logger = logging.getLogger("shadowtrace.llm.credentials")

SERVICE_NAME = "shadowtrace-anthropic"
ACCOUNT_NAME = "anthropic_api_key"
ENV_VAR_NAME = "ANTHROPIC_API_KEY"


@dataclass(frozen=True, slots=True)
class ConnectionTestResult:
    """Outcome of a non-destructive Claude API connection verification."""

    ok: bool
    source: str  # "env" | "keychain" | "none"
    message: str


class ApiKeyStore:
    """Reads/writes the Anthropic API key via env var or OS keychain without ever logging it."""

    def __init__(self, *, keyring_module: Optional[Any] = None) -> None:
        self._keyring = keyring_module

    def _get_keyring(self) -> Optional[Any]:
        if self._keyring is not None:
            return self._keyring
        try:
            import keyring

            return keyring
        except ImportError:
            return None

    def get_api_key(self) -> tuple[Optional[str], str]:
        """Return `(api_key, source)` checking `ANTHROPIC_API_KEY` env var first, then OS keychain."""
        env_key = os.environ.get(ENV_VAR_NAME, "").strip()
        if env_key:
            return env_key, "env"

        kr = self._get_keyring()
        if kr is not None:
            try:
                stored = kr.get_password(SERVICE_NAME, ACCOUNT_NAME)
                if isinstance(stored, str) and stored.strip():
                    return stored.strip(), "keychain"
            except (RuntimeError, OSError, ValueError) as exc:
                logger.warning("OS keychain lookup unavailable: %s", type(exc).__name__)
        return None, "none"

    def save_api_key(self, api_key: str) -> bool:
        """Persist API key securely in the OS keychain (never in plaintext files)."""
        cleaned = api_key.strip()
        if not cleaned or len(cleaned) < 12 or "\n" in cleaned or "\r" in cleaned:
            raise ValueError("API key format is invalid.")

        kr = self._get_keyring()
        if kr is None:
            raise RuntimeError(
                "OS keychain storage requires 'keyring==25.4.1'. Alternatively set ANTHROPIC_API_KEY in your environment."
            )
        kr.set_password(SERVICE_NAME, ACCOUNT_NAME, cleaned)
        logger.info("Anthropic API key saved securely in OS keychain.")
        return True

    def delete_api_key(self) -> None:
        """Remove stored API key from OS keychain if present."""
        kr = self._get_keyring()
        if kr is None:
            return
        try:
            kr.delete_password(SERVICE_NAME, ACCOUNT_NAME)
            logger.info("Anthropic API key removed from OS keychain.")
        except (RuntimeError, OSError, ValueError):
            pass

    @staticmethod
    def mask_key(api_key: Optional[str]) -> str:
        """Return a safe display mask exposing zero secret material."""
        if not api_key:
            return "Not configured"
        if len(api_key) <= 10:
            return "****"
        return f"{api_key[:7]}...{api_key[-4:]}"

    def test_connection(
        self,
        *,
        model_name: str,
        timeout_sec: float = 10.0,
        client_factory: Optional[Any] = None,
    ) -> ConnectionTestResult:
        """Verify credentials and reachability with a minimal 1-token Claude request."""
        key, source = self.get_api_key()
        if not key:
            return ConnectionTestResult(
                ok=False,
                source="none",
                message="No Anthropic API key found. Enter one in Settings or set ANTHROPIC_API_KEY.",
            )

        try:
            if client_factory is not None:
                client = client_factory(api_key=key, timeout=timeout_sec)
            else:
                import anthropic

                client = anthropic.Anthropic(api_key=key, timeout=timeout_sec)

            client.messages.create(
                model=model_name,
                max_tokens=8,
                messages=[{"role": "user", "content": "ping"}],
            )
            return ConnectionTestResult(
                ok=True,
                source=source,
                message=f"Connected to Claude API successfully using {source} credentials.",
            )
        except ImportError:
            return ConnectionTestResult(
                ok=False,
                source=source,
                message="Anthropic SDK not installed. Run: pip install anthropic==0.34.2",
            )
        except (TimeoutError, OSError, RuntimeError, ValueError) as exc:
            return ConnectionTestResult(
                ok=False,
                source=source,
                message=f"Connection test failed: {type(exc).__name__}.",
            )
        except Exception as exc:  # Catch specific Anthropic SDK APIError subclasses safely without logging key
            status = getattr(exc, "status_code", None)
            if status == 401:
                return ConnectionTestResult(
                    ok=False,
                    source=source,
                    message="Invalid Anthropic API key (HTTP 401). Please verify your key.",
                )
            return ConnectionTestResult(
                ok=False,
                source=source,
                message=f"Claude API connection failed ({type(exc).__name__}).",
            )
