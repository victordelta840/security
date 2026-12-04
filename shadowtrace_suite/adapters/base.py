"""Thread-safe standard-library HTTP client for the untouched ShadowTrace Express API.

Connects ONLY to real, verified routes in `server.ts` (`/healthz`, `/readyz`,
`/v1/scans`, `/v1/policy`, `/v1/audit/verify`, `/v1/ai/chat`).
Uses Python 3.11 stdlib (`urllib.request`, `http.client`) so Phase 1 runs with
zero third-party dependencies.
"""

from __future__ import annotations

import http.client
import json
import logging
import socket
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from ..config.schema import NetworkConfig
from ..core.exceptions import AdapterConnectionError

logger = logging.getLogger("shadowtrace.adapters.http")


@dataclass(slots=True)
class HealthStatus:
    """Backend health snapshot from GET /healthz and GET /readyz."""

    online: bool
    service: str
    audit_chain_valid: Optional[bool] = None
    scans_loaded: int = 0
    error: Optional[str] = None


class ShadowTraceHttpClient:
    """Thread-safe HTTP transport for ShadowTrace thin adapters."""

    def __init__(self, network_config: NetworkConfig) -> None:
        self._cfg = network_config
        self._base_url = network_config.api_base_url.rstrip("/")
        self._lock = threading.RLock()
        self._closed = False

    @property
    def base_url(self) -> str:
        return self._base_url

    def close(self) -> None:
        """Mark transport closed during clean application shutdown."""
        with self._lock:
            self._closed = True

    def check_health(self) -> HealthStatus:
        """Query GET /healthz and GET /readyz without throwing on offline state."""
        try:
            health = self.request_json("GET", "/healthz")
            ready = self.request_json("GET", "/readyz")
            return HealthStatus(
                online=health.get("status") == "ok",
                service=str(health.get("service", "shadowtrace-api")),
                audit_chain_valid=bool(ready.get("auditChainValid", True)),
                scans_loaded=int(ready.get("scansLoaded", 0)),
            )
        except AdapterConnectionError as exc:
            return HealthStatus(
                online=False,
                service="shadowtrace-api",
                audit_chain_valid=None,
                scans_loaded=0,
                error=exc.user_message,
            )

    def request_json(
        self,
        method: str,
        endpoint: str,
        payload: Optional[dict[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        """Execute a JSON HTTP request against the ShadowTrace backend."""
        if self._closed:
            raise AdapterConnectionError("ShadowTrace HTTP client has been shut down.")

        url = f"{self._base_url}{endpoint}"
        body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Accept": "application/json", "User-Agent": "ShadowTrace-Suite/1.0"}
        if body_bytes is not None:
            headers["Content-Type"] = "application/json; charset=utf-8"

        req = urllib.request.Request(url=url, data=body_bytes, headers=headers, method=method.upper())
        effective_timeout = timeout if timeout is not None else self._cfg.request_timeout_sec

        try:
            with urllib.request.urlopen(req, timeout=effective_timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                if not raw.strip():
                    return {}
                data = json.loads(raw)
                return data if isinstance(data, dict) else {"data": data}
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
                parsed_err = json.loads(err_body)
                server_msg = str(parsed_err.get("error", err_body))
            except (json.JSONDecodeError, OSError):
                server_msg = err_body or exc.reason
            logger.warning("HTTP %s %s -> %s: %s", method, endpoint, exc.code, server_msg)
            raise AdapterConnectionError(
                f"ShadowTrace server returned HTTP {exc.code}: {server_msg}",
                technical_detail=f"{method} {url} status={exc.code}",
            ) from exc
        except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as exc:
            logger.warning("Network error calling %s %s: %s", method, endpoint, exc)
            raise AdapterConnectionError(
                "Could not reach the ShadowTrace engine (offline or server stopped).",
                technical_detail=str(exc),
            ) from exc
        except json.JSONDecodeError as exc:
            logger.error("Invalid JSON response from %s %s: %s", method, endpoint, exc)
            raise AdapterConnectionError(
                "ShadowTrace server returned malformed JSON.",
                technical_detail=str(exc),
            ) from exc

    def stream_sse_post(
        self,
        endpoint: str,
        payload: dict[str, Any],
        on_event: Callable[[dict[str, Any]], None],
        *,
        cancel_event: Optional[threading.Event] = None,
        timeout: Optional[float] = None,
    ) -> None:
        """Stream Server-Sent Events (SSE) from a POST endpoint (e.g., /v1/ai/chat)."""
        if self._closed:
            raise AdapterConnectionError("ShadowTrace HTTP client has been shut down.")

        parsed = urlparse(f"{self._base_url}{endpoint}")
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        effective_timeout = timeout if timeout is not None else self._cfg.chat_stream_timeout_sec
        conn: http.client.HTTPConnection
        if parsed.scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=effective_timeout)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=effective_timeout)

        body_bytes = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "text/event-stream",
            "User-Agent": "ShadowTrace-Suite/1.0",
        }

        try:
            conn.request("POST", path, body=body_bytes, headers=headers)
            resp = conn.getresponse()
            if resp.status >= 400:
                raw_err = resp.read().decode("utf-8", errors="replace")
                try:
                    msg = str(json.loads(raw_err).get("error", raw_err))
                except json.JSONDecodeError:
                    msg = raw_err or resp.reason
                raise AdapterConnectionError(
                    f"AI chat request failed (HTTP {resp.status}): {msg}",
                    technical_detail=f"POST {endpoint} status={resp.status}",
                )

            while True:
                if self._closed or (cancel_event is not None and cancel_event.is_set()):
                    break
                raw_line = resp.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line.startswith("data:"):
                    continue
                data_str = line[5:].strip()
                if not data_str:
                    continue
                try:
                    event_obj = json.loads(data_str)
                except json.JSONDecodeError:
                    continue
                if isinstance(event_obj, dict):
                    on_event(event_obj)
                    if event_obj.get("done") or event_obj.get("error"):
                        break
        except AdapterConnectionError:
            raise
        except (http.client.HTTPException, socket.timeout, TimeoutError, OSError) as exc:
            logger.warning("SSE stream interrupted on %s: %s", endpoint, exc)
            raise AdapterConnectionError(
                "Connection to ShadowTrace AI stream was interrupted or unavailable.",
                technical_detail=str(exc),
            ) from exc
        finally:
            try:
                conn.close()
            except OSError:
                pass
