"""Thread-safe monthly cost-cap tracker and TTL response cache for Task 7."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from ..core.exceptions import ShadowTraceError
from ..packaging.runtime_paths import get_default_llm_usage_path

logger = logging.getLogger("shadowtrace.llm.usage")

# Conservative published USD per 1M tokens estimates (input, output)
_MODEL_PRICING_PER_M: dict[str, tuple[float, float]] = {
    "haiku": (0.80, 4.00),
    "sonnet": (3.00, 15.00),
    "opus": (15.00, 75.00),
}


class CostCapExceededError(ShadowTraceError):
    """Raised before a cloud LLM call when the user's monthly USD cap is reached."""


@dataclass(slots=True)
class UsageSnapshot:
    month_key: str
    input_tokens: int
    output_tokens: int
    estimated_cost_usd: float
    monthly_cap_usd: float


class UsageTracker:
    """Tracks monthly Claude token usage and strictly enforces the user's USD cap."""

    def __init__(
        self,
        storage_path: Optional[str | Path] = None,
        *,
        monthly_cap_usd: float = 10.0,
    ) -> None:
        self._path = Path(storage_path) if storage_path is not None else get_default_llm_usage_path()
        self._cap = max(0.0, float(monthly_cap_usd))
        self._lock = threading.RLock()
        self._data: dict[str, dict[str, float | int]] = self._load()

    @staticmethod
    def _month_key() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m")

    @staticmethod
    def estimate_cost(model_name: str, input_tokens: int, output_tokens: int) -> float:
        lower = model_name.lower()
        in_rate, out_rate = _MODEL_PRICING_PER_M["sonnet"]
        for key, rates in _MODEL_PRICING_PER_M.items():
            if key in lower:
                in_rate, out_rate = rates
                break
        cost = (max(0, input_tokens) / 1_000_000.0) * in_rate + (
            max(0, output_tokens) / 1_000_000.0
        ) * out_rate
        return round(cost, 6)

    def set_monthly_cap(self, cap_usd: float) -> None:
        with self._lock:
            self._cap = max(0.0, float(cap_usd))

    def get_snapshot(self) -> UsageSnapshot:
        with self._lock:
            mk = self._month_key()
            rec = self._data.get(mk, {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0})
            return UsageSnapshot(
                month_key=mk,
                input_tokens=int(rec.get("input_tokens", 0)),
                output_tokens=int(rec.get("output_tokens", 0)),
                estimated_cost_usd=round(float(rec.get("cost_usd", 0.0)), 6),
                monthly_cap_usd=self._cap,
            )

    def assert_within_cap(self) -> None:
        """Raise CostCapExceededError if current month's spend reached or exceeded the cap."""
        snap = self.get_snapshot()
        if self._cap <= 0.0 or snap.estimated_cost_usd >= self._cap:
            raise CostCapExceededError(
                f"Monthly Cloud AI cost cap (${self._cap:.2f}) reached "
                f"(current spend: ${snap.estimated_cost_usd:.4f}). Using offline assistant instead."
            )

    def record(self, model_name: str, input_tokens: int, output_tokens: int) -> UsageSnapshot:
        cost = self.estimate_cost(model_name, input_tokens, output_tokens)
        with self._lock:
            mk = self._month_key()
            rec = self._data.setdefault(mk, {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0})
            rec["input_tokens"] = int(rec.get("input_tokens", 0)) + max(0, int(input_tokens))
            rec["output_tokens"] = int(rec.get("output_tokens", 0)) + max(0, int(output_tokens))
            rec["cost_usd"] = round(float(rec.get("cost_usd", 0.0)) + cost, 6)
            self._save()
            return self.get_snapshot()

    def _load(self) -> dict[str, dict[str, float | int]]:
        if not self._path.exists():
            return {}
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except (json.JSONDecodeError, OSError):
            return {}

    def _save(self) -> None:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._path.with_name(f"{self._path.name}.tmp")
            tmp.write_text(json.dumps(self._data, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp, self._path)
        except OSError as exc:
            logger.warning("Failed persisting LLM usage tracker: %s", exc)


class ResponseCache:
    """Thread-safe TTL cache for repeated identical questions (reduces API spend)."""

    def __init__(self, *, ttl_sec: float = 300.0, max_entries: int = 64) -> None:
        self._ttl = max(0.0, float(ttl_sec))
        self._max_entries = max(1, int(max_entries))
        self._lock = threading.Lock()
        self._store: dict[str, tuple[float, Any]] = {}

    @staticmethod
    def make_key(question: str, context_fingerprint: str, model_name: str) -> str:
        raw = f"{model_name}|{context_fingerprint}|{' '.join(question.strip().lower().split())}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def get(self, key: str) -> Optional[Any]:
        if self._ttl <= 0.0:
            return None
        now = time.monotonic()
        with self._lock:
            hit = self._store.get(key)
            if hit is None:
                return None
            expires_at, value = hit
            if now > expires_at:
                self._store.pop(key, None)
                return None
            return value

    def set(self, key: str, value: Any) -> None:
        if self._ttl <= 0.0:
            return
        with self._lock:
            if len(self._store) >= self._max_entries:
                oldest_key = min(self._store.items(), key=lambda kv: kv[1][0])[0]
                self._store.pop(oldest_key, None)
            self._store[key] = (time.monotonic() + self._ttl, value)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()
