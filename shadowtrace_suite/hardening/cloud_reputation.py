"""Task 9.8: Opt-In Hash-Only Cloud Threat Intelligence Client with TTL Cache & Rate Limiter.

Privacy & Security Rules:
- Strictly OPT-IN (disabled unless user enables it AND supplies their own API key).
- Sends ONLY validated 64-hex SHA-256 hashes (NEVER uploads raw files or filenames).
- Enforces strict token-bucket rate limiting and local TTL response caching.
- Uses HTTPS with TLS certificate verification.
"""

from __future__ import annotations

import json
import logging
import re
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable, Optional

logger = logging.getLogger("shadowtrace.hardening.cloud_reputation")

_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


@dataclass(frozen=True, slots=True)
class HashReputationResult:
    sha256: str
    source: str  # "disabled" | "cache" | "cloud_api" | "rate_limited" | "error"
    malicious_votes: int = 0
    total_engines: int = 0
    risk_score: float = 0.0
    note: str = ""


class CloudHashReputationClient:
    """Opt-in SHA-256 hash-only reputation lookup with TTL cache & rate limiting."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        api_key: Optional[str] = None,
        endpoint_template: str = "https://www.virustotal.com/api/v3/files/{sha256}",
        max_requests_per_minute: int = 4,
        cache_ttl_sec: float = 3600.0,
        http_get_fn: Optional[Callable[[str, dict[str, str], float], dict[str, object]]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self.enabled = enabled
        self._api_key = (api_key or "").strip() or None
        self._endpoint_template = endpoint_template
        self._max_rpm = max(1, int(max_requests_per_minute))
        self._cache_ttl = max(10.0, float(cache_ttl_sec))
        self._http_get_fn = http_get_fn
        self._clock = clock or time.monotonic

        self._lock = threading.RLock()
        self._cache: dict[str, tuple[float, HashReputationResult]] = {}
        self._request_timestamps: list[float] = []

    def lookup_sha256(self, sha256: str, *, timeout_sec: float = 6.0) -> HashReputationResult:
        digest = (sha256 or "").strip().lower()
        if not _SHA256_RE.match(digest):
            raise ValueError("Cloud reputation lookup accepts only valid 64-character SHA-256 hex hashes.")

        if not self.enabled or not self._api_key:
            return HashReputationResult(
                sha256=digest,
                source="disabled",
                note="Opt-in cloud hash intelligence is disabled or no user API key configured.",
            )

        now = float(self._clock())
        with self._lock:
            cached = self._cache.get(digest)
            if cached is not None and cached[0] > now:
                res = cached[1]
                return HashReputationResult(
                    sha256=res.sha256,
                    source="cache",
                    malicious_votes=res.malicious_votes,
                    total_engines=res.total_engines,
                    risk_score=res.risk_score,
                    note="Served from local TTL hash cache.",
                )
            cutoff = now - 60.0
            self._request_timestamps = [ts for ts in self._request_timestamps if ts >= cutoff]
            if len(self._request_timestamps) >= self._max_rpm:
                return HashReputationResult(
                    sha256=digest,
                    source="rate_limited",
                    note=f"Rate limit ({self._max_rpm}/min) reached; skipping cloud lookup.",
                )
            self._request_timestamps.append(now)

        url = self._endpoint_template.format(sha256=digest)
        headers = {"x-apikey": self._api_key, "Accept": "application/json"}
        try:
            payload = (
                self._http_get_fn(url, headers, timeout_sec)
                if self._http_get_fn is not None
                else self._default_https_get(url, headers, timeout_sec)
            )
            stats = (
                payload.get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
                if isinstance(payload, dict)
                else {}
            )
            malicious = int(stats.get("malicious", 0)) if isinstance(stats, dict) else 0
            suspicious = int(stats.get("suspicious", 0)) if isinstance(stats, dict) else 0
            total = (
                sum(int(v) for v in stats.values() if isinstance(v, (int, float)))
                if isinstance(stats, dict)
                else 0
            )
            score = min(1.0, (malicious * 1.0 + suspicious * 0.5) / max(1, min(total, 15))) if (malicious or suspicious) else 0.0
            result = HashReputationResult(
                sha256=digest,
                source="cloud_api",
                malicious_votes=malicious,
                total_engines=total,
                risk_score=round(score, 4),
                note=f"{malicious}/{total} intelligence engines flagged hash." if total else "Hash unknown.",
            )
            with self._lock:
                self._cache[digest] = (now + self._cache_ttl, result)
            return result
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            logger.warning("Hash reputation lookup failed (%s); continuing locally.", type(exc).__name__)
            return HashReputationResult(
                sha256=digest,
                source="error",
                note="Cloud reputation lookup unavailable; continuing with local engines.",
            )

    @staticmethod
    def _default_https_get(url: str, headers: dict[str, str], timeout_sec: float) -> dict[str, object]:
        if not url.lower().startswith("https://"):
            raise ValueError("Cloud reputation endpoint MUST use HTTPS.")
        ctx = ssl.create_default_context()
        req = urllib.request.Request(url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=timeout_sec, context=ctx) as resp:
            return json.loads(resp.read().decode("utf-8"))
