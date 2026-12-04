"""Task 7: Claude API LLM Assistant (`Shadow`) with Privacy, Tools, and Offline Fallback."""

from __future__ import annotations

from .client import AssistantReply, PendingToolAction, ShadowLLMAssistant
from .config import LLMConfig, LLMConfigManager
from .credentials import ApiKeyStore, ConnectionTestResult
from .persona import SHADOW_SYSTEM_PROMPT, enforce_verdict_truth
from .privacy import (
    FIRST_RUN_PRIVACY_DISCLOSURE,
    build_safe_file_metadata,
    redact_path,
    sanitize_untrusted_text,
    wrap_untrusted_data,
)
from .tools import (
    TOOL_DEFINITIONS,
    WHITELISTED_TOOL_NAMES,
    ToolCallOutcome,
    ToolDispatcher,
    ToolValidationError,
)
from .usage import CostCapExceededError, ResponseCache, UsageTracker

__all__ = [
    "ApiKeyStore",
    "AssistantReply",
    "ConnectionTestResult",
    "CostCapExceededError",
    "FIRST_RUN_PRIVACY_DISCLOSURE",
    "LLMConfig",
    "LLMConfigManager",
    "PendingToolAction",
    "ResponseCache",
    "SHADOW_SYSTEM_PROMPT",
    "ShadowLLMAssistant",
    "TOOL_DEFINITIONS",
    "ToolCallOutcome",
    "ToolDispatcher",
    "ToolValidationError",
    "UsageTracker",
    "WHITELISTED_TOOL_NAMES",
    "build_safe_file_metadata",
    "enforce_verdict_truth",
    "redact_path",
    "sanitize_untrusted_text",
    "wrap_untrusted_data",
]
