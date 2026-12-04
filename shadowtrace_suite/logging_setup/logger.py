"""Rotating file logging and global crash-prevention exception hooks.

Writes structured technical diagnostics to logs/shadowtrace.log while allowing
GUI/CLI layers to display friendly error messages without terminating the app.
"""

from __future__ import annotations

import logging
import sys
import threading
import traceback
from logging.handlers import RotatingFileHandler
from pathlib import Path
from types import TracebackType
from typing import Callable, Optional, Type

from ..config.schema import LoggingConfig


FriendlyErrorCallback = Callable[[str, str], None]

_LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(threadName)s | %(name)s | %(message)s"
_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"


def configure_logging(
    logging_config: Optional[LoggingConfig] = None,
    *,
    console_output: bool = False,
) -> logging.Logger:
    """Configure the root 'shadowtrace' logger with RotatingFileHandler.

    Falls back gracefully to stderr logging if the log directory is read-only.
    """
    cfg = logging_config or LoggingConfig()
    root_logger = logging.getLogger("shadowtrace")
    level = getattr(logging, cfg.level.upper(), logging.INFO)
    root_logger.setLevel(level)

    # Clear prior handlers safely to avoid duplicate log lines on re-init.
    for existing in list(root_logger.handlers):
        root_logger.removeHandler(existing)
        try:
            existing.close()
        except OSError:
            pass

    formatter = logging.Formatter(fmt=_LOG_FORMAT, datefmt=_DATE_FORMAT)

    log_path = Path(cfg.log_file)
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            filename=str(log_path),
            maxBytes=cfg.max_bytes,
            backupCount=cfg.backup_count,
            encoding="utf-8",
            delay=True,
        )
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter)
        root_logger.addHandler(file_handler)
    except (PermissionError, OSError) as exc:
        fallback_handler = logging.StreamHandler(sys.stderr)
        fallback_handler.setLevel(level)
        fallback_handler.setFormatter(formatter)
        root_logger.addHandler(fallback_handler)
        root_logger.warning(
            "Could not initialize rotating file log at '%s' (%s); using stderr.",
            log_path,
            exc,
        )

    if console_output:
        stream_handler = logging.StreamHandler(sys.stderr)
        stream_handler.setLevel(level)
        stream_handler.setFormatter(formatter)
        root_logger.addHandler(stream_handler)

    root_logger.propagate = False
    return root_logger


def install_global_exception_handlers(
    on_friendly_error: Optional[FriendlyErrorCallback] = None,
) -> None:
    """Install sys.excepthook and threading.excepthook so unhandled errors are logged safely.

    Args:
        on_friendly_error: Optional callback(title, friendly_message) invoked
            when an unexpected exception escapes a thread or event loop.
    """
    logger = logging.getLogger("shadowtrace.crash_guard")

    def _notify(title: str, exc: BaseException) -> None:
        friendly = (
            "ShadowTrace encountered an unexpected error and prevented a crash. "
            f"Details were written to logs/shadowtrace.log ({type(exc).__name__})."
        )
        if on_friendly_error is not None:
            try:
                on_friendly_error(title, friendly)
            except RuntimeError as cb_exc:
                logger.error("Friendly error callback failed: %s", cb_exc)

    def _sys_excepthook(
        exc_type: Type[BaseException],
        exc_value: BaseException,
        exc_tb: Optional[TracebackType],
    ) -> None:
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc_value, exc_tb)
            return
        formatted = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        logger.critical("Unhandled main-thread exception:\n%s", formatted)
        _notify("Unexpected Application Error", exc_value)

    def _thread_excepthook(args: threading.ExceptHookArgs) -> None:
        if args.exc_type is SystemExit:
            return
        formatted = "".join(
            traceback.format_exception(args.exc_type, args.exc_value, args.exc_traceback)
        )
        thread_name = args.thread.name if args.thread is not None else "unknown-thread"
        logger.critical("Unhandled worker-thread exception in '%s':\n%s", thread_name, formatted)
        if args.exc_value is not None:
            _notify(f"Background Task Error ({thread_name})", args.exc_value)

    sys.excepthook = _sys_excepthook
    threading.excepthook = _thread_excepthook
