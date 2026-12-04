"""Application bootstrap wiring config, rotating logging, safety guards, and thin adapters."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .adapters import (
    ChatbotAdapter,
    HealthStatus,
    ProtectionAdapter,
    ScannerAdapter,
    ShadowTraceHttpClient,
)
from .config import ConfigLoadResult, ConfigManager, ShadowTraceConfig
from .core import PathGuard, QuarantineManager
from .logging_setup import configure_logging, install_global_exception_handlers
from .logging_setup.logger import FriendlyErrorCallback


@dataclass
class ShadowTraceRuntime:
    """Container holding all Phase 1 services with clean shutdown lifecycle."""

    config_manager: ConfigManager
    config_result: ConfigLoadResult
    config: ShadowTraceConfig
    logger: logging.Logger
    path_guard: PathGuard
    quarantine: QuarantineManager
    http_client: ShadowTraceHttpClient
    scanner: ScannerAdapter
    protection: ProtectionAdapter
    chatbot: ChatbotAdapter
    initial_health: HealthStatus

    def shutdown(self) -> None:
        """Stop active streams and close transport handles cleanly."""
        self.chatbot.cancel_active_stream()
        self.http_client.close()
        self.logger.info("ShadowTrace runtime shut down cleanly.")


def create_runtime(
    config_path: Optional[Path | str] = None,
    *,
    console_logging: bool = False,
    on_friendly_error: Optional[FriendlyErrorCallback] = None,
    app_root: Optional[Path] = None,
) -> ShadowTraceRuntime:
    """Initialize config, rotating logs, crash hooks, guards, and thin adapters."""
    cfg_manager = ConfigManager(config_path=config_path)
    cfg_result = cfg_manager.load()
    cfg = cfg_result.config

    root_logger = configure_logging(cfg.logging, console_output=console_logging)
    install_global_exception_handlers(on_friendly_error=on_friendly_error)

    if cfg_result.user_notice:
        root_logger.warning("Config notice: %s", cfg_result.user_notice)

    path_guard = PathGuard(
        app_root=app_root,
        allow_system_paths=cfg.scanner.allow_system_paths,
        excluded_paths=cfg.scanner.excluded_paths,
        excluded_extensions=cfg.scanner.excluded_extensions,
    )
    quarantine = QuarantineManager(cfg.quarantine, cfg.protection, path_guard)
    http_client = ShadowTraceHttpClient(cfg.network)
    health = http_client.check_health()

    effective_safe_mode = cfg.safe_mode or (
        not health.online and cfg.network.offline_safe_mode_fallback
    )
    if effective_safe_mode and not cfg.safe_mode:
        root_logger.warning(
            "ShadowTrace backend offline (%s); entering Safe Mode automatically.",
            health.error,
        )

    scanner = ScannerAdapter(
        http_client,
        cfg.scanner,
        path_guard,
        safe_mode=effective_safe_mode,
    )
    protection = ProtectionAdapter(http_client, cfg.protection, quarantine)
    chatbot = ChatbotAdapter(http_client, safe_mode=effective_safe_mode)

    root_logger.info(
        "ShadowTrace runtime initialized (backend_online=%s, safe_mode=%s, api=%s)",
        health.online,
        effective_safe_mode,
        cfg.network.api_base_url,
    )
    return ShadowTraceRuntime(
        config_manager=cfg_manager,
        config_result=cfg_result,
        config=cfg,
        logger=root_logger,
        path_guard=path_guard,
        quarantine=quarantine,
        http_client=http_client,
        scanner=scanner,
        protection=protection,
        chatbot=chatbot,
        initial_health=health,
    )
