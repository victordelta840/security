"""Thin adapter layer bridging the untouched ShadowTrace engine via documented HTTP APIs."""

from .base import HealthStatus, ShadowTraceHttpClient
from .chatbot_adapter import ChatMessage, ChatResponse, ChatbotAdapter
from .protection_adapter import ProtectionAdapter, ShieldStatusSnapshot
from .scanner_adapter import FileScanVerdict, ScanControl, ScanProgressEvent, ScannerAdapter

__all__ = [
    "ChatMessage",
    "ChatResponse",
    "ChatbotAdapter",
    "FileScanVerdict",
    "HealthStatus",
    "ProtectionAdapter",
    "ScanControl",
    "ScanProgressEvent",
    "ScannerAdapter",
    "ShadowTraceHttpClient",
    "ShieldStatusSnapshot",
]
