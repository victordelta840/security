"""Validated configuration for Task 7 Claude LLM Assistant (models never hardcoded)."""

from __future__ import annotations

import json
import logging
import os
import threading
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Optional

from ..packaging.runtime_paths import get_default_llm_config_path

logger = logging.getLogger("shadowtrace.llm.config")

DEFAULT_FAST_MODEL = "claude-3-5-haiku-latest"
DEFAULT_STRONG_MODEL = "claude-3-5-sonnet-latest"


@dataclass(slots=True)
class LLMConfig:
    """Opt-in Cloud AI configuration; defaults strictly to Local-Only Offline mode."""

    cloud_ai_enabled: bool = False
    local_only_mode: bool = True
    consent_acknowledged: bool = False
    fast_model: str = DEFAULT_FAST_MODEL
    strong_model: str = DEFAULT_STRONG_MODEL
    active_model_tier: str = "fast"  # "fast" | "strong"
    timeout_sec: float = 25.0
    max_retries: int = 3
    monthly_cost_cap_usd: float = 10.0
    max_memory_turns: int = 8
    cache_ttl_sec: float = 300.0
    max_output_tokens: int = 512

    def selected_model(self, *, detailed: bool = False) -> str:
        """Select configured fast or strong model name from config (never hardcoded in caller)."""
        if detailed or self.active_model_tier == "strong":
            return self.strong_model
        return self.fast_model

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Any) -> LLMConfig:
        if not isinstance(raw, dict):
            return cls()
        tier = str(raw.get("active_model_tier", "fast")).lower()
        if tier not in ("fast", "strong"):
            tier = "fast"
        fast = str(raw.get("fast_model", DEFAULT_FAST_MODEL)).strip() or DEFAULT_FAST_MODEL
        strong = str(raw.get("strong_model", DEFAULT_STRONG_MODEL)).strip() or DEFAULT_STRONG_MODEL
        return cls(
            cloud_ai_enabled=bool(raw.get("cloud_ai_enabled", False)),
            local_only_mode=bool(raw.get("local_only_mode", True)),
            consent_acknowledged=bool(raw.get("consent_acknowledged", False)),
            fast_model=fast[:80],
            strong_model=strong[:80],
            active_model_tier=tier,
            timeout_sec=max(2.0, min(120.0, float(raw.get("timeout_sec", 25.0)))),
            max_retries=max(0, min(5, int(raw.get("max_retries", 3)))),
            monthly_cost_cap_usd=max(0.0, min(1000.0, float(raw.get("monthly_cost_cap_usd", 10.0)))),
            max_memory_turns=max(2, min(20, int(raw.get("max_memory_turns", 8)))),
            cache_ttl_sec=max(0.0, min(3600.0, float(raw.get("cache_ttl_sec", 300.0)))),
            max_output_tokens=max(64, min(2048, int(raw.get("max_output_tokens", 512)))),
        )


class LLMConfigManager:
    """Thread-safe atomic persistence for LLMConfig (stores zero API keys)."""

    def __init__(self, path: Optional[str | Path] = None) -> None:
        self._path = Path(path) if path is not None else get_default_llm_config_path()
        self._lock = threading.RLock()

    def load(self) -> LLMConfig:
        with self._lock:
            if not self._path.exists():
                cfg = LLMConfig()
                self.save(cfg)
                return cfg
            try:
                raw = json.loads(self._path.read_text(encoding="utf-8"))
                return LLMConfig.from_dict(raw)
            except (json.JSONDecodeError, OSError, ValueError) as exc:
                logger.warning("Corrupt LLM config at %s (%s); resetting to Local-Only defaults.", self._path, exc)
                cfg = LLMConfig()
                self.save(cfg)
                return cfg

    def save(self, config: LLMConfig) -> None:
        with self._lock:
            try:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                tmp = self._path.with_name(f"{self._path.name}.tmp")
                tmp.write_text(json.dumps(config.to_dict(), indent=2) + "\n", encoding="utf-8")
                os.replace(tmp, self._path)
            except OSError as exc:
                logger.warning("Failed to save LLM config to %s: %s", self._path, exc)
