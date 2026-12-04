"""Headless ShadowTrace CLI with exact exit codes (0/1/2) and strict --json output.

Exit codes (Rule F):
- 0 (`EXIT_OK`): Clean execution, zero threats found.
- 1 (`EXIT_ERROR`): Argument error, blocked path, I/O error, or unconfirmed quarantine.
- 2 (`EXIT_THREATS_FOUND`): Threat verdicts (`BLOCK` or `WARN`) or tampered audit detected.

Zero GUI imports occur unless the user explicitly runs `shadowtrace gui`.
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
from pathlib import Path
from typing import Any, Optional, Sequence, TextIO

from ..adapters import ChatMessage, FileScanVerdict, ScanControl
from ..bootstrap import ShadowTraceRuntime, create_runtime
from ..core.exceptions import ScanAbortedError, ShadowTraceError
from ..core.path_guard import to_os_readable_path
from ..llm_assistant import (
    LLMConfigManager,
    ShadowLLMAssistant,
    ToolDispatcher,
    build_safe_file_metadata,
)
from ..security.advanced_levels import (
    ADVANCED_LEVEL_PRESETS,
    AdvancedSecurityLevel,
    AdvancedSecurityLevelManager,
    DoubleConfirmationRequiredError,
    LoweringConfirmationRequiredError,
    PinRequiredError,
    SecurityLevelError,
)
from ..packaging.self_test import run_self_test
from .formatter import emit_human_kv, emit_human_table, emit_json
from .validators import (
    VALID_SHIELD_KEYS,
    sanitize_path_arg,
    sanitize_text_arg,
    validate_confidence,
    validate_quarantine_id,
    validate_shield_key,
)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_THREATS_FOUND = 2


def _verdict_to_dict(verdict: FileScanVerdict) -> dict[str, Any]:
    return {
        "path": verdict.path,
        "sha256": verdict.sha256,
        "size_bytes": verdict.size_bytes,
        "decision": verdict.decision,
        "risk_score": verdict.risk_score,
        "corrupted": verdict.corrupted,
        "safe_mode_used": verdict.safe_mode_used,
        "backend_scan_id": verdict.backend_scan_id,
        "duration_ms": verdict.duration_ms,
        "reasons": list(verdict.reasons),
    }


def build_parser() -> argparse.ArgumentParser:
    """Build the validated argparse CLI specification."""
    sub_common = argparse.ArgumentParser(add_help=False)
    sub_common.add_argument(
        "--config",
        dest="config_path",
        default=argparse.SUPPRESS,
        help="Optional path to shadowtrace_config.json.",
    )
    sub_common.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit clean machine-readable JSON only to stdout.",
    )
    sub_common.add_argument(
        "--safe-mode",
        dest="safe_mode",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Force Safe Mode (offline static scanning, no AI streaming).",
    )

    parser = argparse.ArgumentParser(
        prog="shadowtrace",
        description="ShadowTrace Protection Console CLI (headless, zero-regression adapter interface).",
    )
    parser.add_argument(
        "--config",
        dest="config_path",
        default=None,
        help="Optional path to shadowtrace_config.json.",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        default=False,
        help="Emit clean machine-readable JSON only to stdout.",
    )
    parser.add_argument(
        "--safe-mode",
        dest="safe_mode",
        action="store_true",
        default=False,
        help="Force Safe Mode (offline static scanning, no AI streaming).",
    )
    parser.add_argument(
        "--self-test",
        dest="self_test",
        action="store_true",
        default=False,
        help="Run packaging & runtime self-test (imports, model, config, mic, quarantine, icons).",
    )

    sub = parser.add_subparsers(dest="command", required=False)

    # self-test
    sub.add_parser(
        "self-test",
        parents=[sub_common],
        help="Run packaging & runtime self-test checks.",
    )

    # status
    sub.add_parser(
        "status",
        parents=[sub_common],
        help="Show real-time shield status, backend health, and audit integrity.",
    )

    # quick-scan
    sub.add_parser(
        "quick-scan",
        parents=[sub_common],
        help="Run policy re-evaluation and SHA-256 audit chain verification.",
    )

    # scan <target>
    p_scan = sub.add_parser(
        "scan",
        parents=[sub_common],
        help="Statically stream-scan a file or folder (read-only).",
    )
    p_scan.add_argument("target", help="File or directory path to scan.")
    p_scan.add_argument(
        "--offline",
        action="store_true",
        help="Run local static safe-mode inspection without sending snippets to backend.",
    )
    p_scan.add_argument(
        "--allow-system-paths",
        action="store_true",
        help="Explicitly override critical OS/app path protection for this scan.",
    )

    # shield <name> --on|--off
    p_shield = sub.add_parser(
        "shield",
        parents=[sub_common],
        help="Enable or disable a real-time protection shield.",
    )
    p_shield.add_argument("shield_key", choices=VALID_SHIELD_KEYS, help="Shield identifier.")
    toggle_group = p_shield.add_mutually_exclusive_group(required=True)
    toggle_group.add_argument("--on", action="store_true", help="Enable this shield.")
    toggle_group.add_argument("--off", action="store_true", help="Disable this shield.")

    # quarantine <list|add|restore>
    p_quar = sub.add_parser(
        "quarantine",
        parents=[sub_common],
        help="Manage the reversible protected Quarantine Vault.",
    )
    q_sub = p_quar.add_subparsers(dest="q_action", required=True)
    q_sub.add_parser("list", parents=[sub_common], help="List quarantined files with SHA-256 metadata.")

    p_q_add = q_sub.add_parser(
        "add",
        parents=[sub_common],
        help="Move a suspicious file into reversible quarantine.",
    )
    p_q_add.add_argument("target", help="Path to the file to quarantine.")
    p_q_add.add_argument("--reason", default="Manual CLI quarantine", help="Quarantine reason.")
    p_q_add.add_argument(
        "--confidence",
        type=float,
        default=0.95,
        help="Detection confidence score in [0.0, 1.0].",
    )
    p_q_add.add_argument(
        "--yes",
        action="store_true",
        help="Confirm moving the file to quarantine (required for safety).",
    )

    p_q_restore = q_sub.add_parser(
        "restore",
        parents=[sub_common],
        help="Restore a quarantined file after SHA-256 integrity verification.",
    )
    p_q_restore.add_argument("quarantine_id", help="Quarantine Vault ID (e.g., q-a1b2c3d4e5f6).")
    p_q_restore.add_argument("--to", dest="restore_to", default=None, help="Optional destination path.")
    p_q_restore.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow overwriting an existing file at destination.",
    )

    # chat <prompt>
    p_chat = sub.add_parser(
        "chat",
        parents=[sub_common],
        help="Ask the ShadowTrace AI Security Advisor a question.",
    )
    p_chat.add_argument("prompt", help="Security question in English, Hindi, or Hinglish.")
    p_chat.add_argument("--scan-id", dest="scan_id", default=None, help="Optional focused scan ID.")

    # ask <prompt> (Task 7: Claude API LLM + Offline Fallback + --file + --repl)
    p_ask = sub.add_parser(
        "ask",
        parents=[sub_common],
        help="Ask Shadow AI (Claude API with offline fallback) about scans or files.",
    )
    p_ask.add_argument(
        "prompt",
        nargs="?",
        default=None,
        help="Security question for Shadow (optional when --repl is used).",
    )
    p_ask.add_argument(
        "--file",
        dest="file_path",
        default=None,
        help="Statically inspect a file and pass ONLY redacted metadata/indicators to Shadow.",
    )
    p_ask.add_argument(
        "--offline",
        action="store_true",
        help="Force local-only offline fallback assistant without calling Claude API.",
    )
    p_ask.add_argument(
        "--repl",
        action="store_true",
        help="Start an interactive multi-turn Q&A session (type 'exit' or Ctrl+C to quit).",
    )

    # level (--show | --set basic|standard|advanced|maximum|lockdown) (Task 5 Upgraded)
    p_level = sub.add_parser(
        "level",
        parents=[sub_common],
        help="View or switch the 5-tier Quick Heal security level preset.",
    )
    lvl_group = p_level.add_mutually_exclusive_group(required=True)
    lvl_group.add_argument("--show", action="store_true", help="Show active security level and settings.")
    lvl_group.add_argument(
        "--set",
        dest="set_level",
        choices=("basic", "standard", "advanced", "maximum", "lockdown"),
        help="Switch to a security level preset.",
    )
    p_level.add_argument(
        "--yes",
        action="store_true",
        help="Confirm lowering protection level when moving to a lower preset.",
    )
    p_level.add_argument(
        "--confirm-lockdown",
        action="store_true",
        help="Provide required double confirmation when activating Lockdown mode.",
    )
    p_level.add_argument(
        "--pin",
        dest="pin",
        default=None,
        help="Lockdown PIN when leaving Lockdown mode (never logged).",
    )

    # gui (lazy import only when invoked)
    p_gui = sub.add_parser(
        "gui",
        parents=[sub_common],
        help="Launch the Phase 2 PySide6 Quick Heal + Jarvis desktop GUI.",
    )
    p_gui.add_argument(
        "--no-animations",
        action="store_true",
        help="Disable Jarvis HUD animations for reduced motion.",
    )

    return parser


def _emit_error(
    message: str,
    *,
    json_output: bool,
    stdout: TextIO,
    stderr: TextIO,
    code: str = "cli_error",
) -> int:
    if json_output:
        emit_json({"ok": False, "error": message, "code": code, "exit_code": EXIT_ERROR}, stream=stdout)
    else:
        stderr.write(f"Error: {message}\n")
        stderr.flush()
    return EXIT_ERROR


def _handle_status(
    runtime: ShadowTraceRuntime,
    *,
    json_output: bool,
    stdout: TextIO,
) -> int:
    snap = runtime.protection.get_status_snapshot()
    quarantined = runtime.protection.list_quarantined_files()
    payload = {
        "ok": True,
        "command": "status",
        "backend_online": snap.backend_online,
        "safe_mode": runtime.config.safe_mode or not snap.backend_online,
        "security_level": snap.security_level.value,
        "active_shields": snap.active_shield_count,
        "total_shields": snap.total_shield_count,
        "shields": snap.shields,
        "audit_chain_valid": snap.audit_chain_valid,
        "quarantine_count": len(quarantined),
        "exit_code": EXIT_THREATS_FOUND if snap.audit_chain_valid is False else EXIT_OK,
    }
    if json_output:
        emit_json(payload, stream=stdout)
    else:
        audit_text = (
            "VERIFIED"
            if snap.audit_chain_valid is True
            else ("TAMPERED" if snap.audit_chain_valid is False else "OFFLINE")
        )
        emit_human_kv(
            "ShadowTrace Protection Status",
            [
                ("Backend Engine", "Online" if snap.backend_online else "Offline (Safe Mode)"),
                ("Security Profile", snap.security_level.value.upper()),
                ("Real-Time Shields", f"{snap.active_shield_count}/{snap.total_shield_count} enabled"),
                ("SHA-256 Audit Chain", audit_text),
                ("Quarantine Vault", f"{len(quarantined)} item(s)"),
            ],
            stream=stdout,
        )
    return EXIT_THREATS_FOUND if snap.audit_chain_valid is False else EXIT_OK


def _handle_quick_scan(
    runtime: ShadowTraceRuntime,
    *,
    json_output: bool,
    stdout: TextIO,
) -> int:
    reeval_changed = 0
    offline_notice: Optional[str] = None
    blocked_count = 0
    warned_count = 0

    if not runtime.config.safe_mode:
        try:
            res = runtime.scanner.reevaluate_all_scans()
            reeval_changed = int(res.get("changedCount", 0))
            scans = res.get("scans", [])
            if isinstance(scans, list):
                blocked_count = sum(1 for s in scans if isinstance(s, dict) and s.get("decision") == "BLOCK")
                warned_count = sum(1 for s in scans if isinstance(s, dict) and s.get("decision") == "WARN")
        except ShadowTraceError as exc:
            offline_notice = exc.user_message

    snap = runtime.protection.get_status_snapshot()
    threats_present = (snap.audit_chain_valid is False) or blocked_count > 0 or warned_count > 0
    exit_code = EXIT_THREATS_FOUND if threats_present else EXIT_OK

    payload = {
        "ok": True,
        "command": "quick-scan",
        "backend_online": snap.backend_online,
        "audit_chain_valid": snap.audit_chain_valid,
        "reevaluated_changes": reeval_changed,
        "blocked_scans": blocked_count,
        "warned_scans": warned_count,
        "offline_notice": offline_notice,
        "exit_code": exit_code,
    }
    if json_output:
        emit_json(payload, stream=stdout)
    else:
        emit_human_kv(
            "ShadowTrace Quick Health Scan",
            [
                ("Audit Chain", str(snap.audit_chain_valid)),
                ("Policy Gate Changes", str(reeval_changed)),
                ("Blocked Scans", str(blocked_count)),
                ("Warned Scans", str(warned_count)),
                ("Mode Notice", offline_notice or "Full backend policy evaluation completed"),
            ],
            stream=stdout,
        )
    return exit_code


def _handle_scan(
    runtime: ShadowTraceRuntime,
    args: argparse.Namespace,
    *,
    json_output: bool,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    target_str = sanitize_path_arg(args.target, field_name="target")
    control = ScanControl()

    # Handle Ctrl+C cleanly without leaving partial state.
    prev_handler = signal.getsignal(signal.SIGINT)
    if prev_handler is not None:
        try:
            signal.signal(signal.SIGINT, lambda _signum, _frame: control.cancel())
        except ValueError:
            pass  # Not on main thread (e.g., unit test runner)

    use_backend = not (args.offline or runtime.config.safe_mode)
    override_sys = True if args.allow_system_paths else None

    try:
        resolved = runtime.path_guard.assert_allowed_for_action(
            target_str,
            action="scan",
            must_exist=True,
            override_system_guard=override_sys,
        )
        if os.path.isdir(to_os_readable_path(resolved)):
            verdicts = runtime.scanner.scan_directory(
                resolved,
                control=control,
                use_backend=use_backend,
                override_system_guard=override_sys,
            )
        else:
            verdicts = [
                runtime.scanner.scan_file(
                    resolved,
                    control=control,
                    use_backend=use_backend,
                    override_system_guard=override_sys,
                )
            ]
    except ScanAbortedError:
        return _emit_error(
            "Scan canceled by user interrupt.",
            json_output=json_output,
            stdout=stdout,
            stderr=stderr,
            code="scan_canceled",
        )
    except (ShadowTraceError, FileNotFoundError, PermissionError, OSError) as exc:
        return _emit_error(str(exc), json_output=json_output, stdout=stdout, stderr=stderr, code="scan_error")
    finally:
        try:
            signal.signal(signal.SIGINT, prev_handler)
        except (ValueError, TypeError):
            pass

    threats = [v for v in verdicts if v.decision in ("BLOCK", "WARN")]
    errors = [v for v in verdicts if v.decision == "ERROR"]
    skipped = [v for v in verdicts if v.decision == "SKIPPED"]
    if threats:
        exit_code = EXIT_THREATS_FOUND
    elif errors and len(errors) == len(verdicts):
        exit_code = EXIT_ERROR
    else:
        exit_code = EXIT_OK

    payload = {
        "ok": exit_code != EXIT_ERROR,
        "command": "scan",
        "target": str(resolved),
        "total_files": len(verdicts),
        "threats_found": len(threats),
        "skipped_files": len(skipped),
        "error_files": len(errors),
        "exit_code": exit_code,
        "verdicts": [_verdict_to_dict(v) for v in verdicts],
    }

    if json_output:
        emit_json(payload, stream=stdout)
    else:
        rows = [
            [
                v.decision,
                f"{int(round(v.risk_score * 100))}%",
                "CORRUPTED" if v.corrupted else "OK",
                v.path,
                "; ".join(v.reasons),
            ]
            for v in verdicts
        ]
        emit_human_table(
            f"ShadowTrace Static Scan ({len(verdicts)} file(s), {len(threats)} threat(s))",
            ["Decision", "Risk", "Integrity", "File", "Findings"],
            rows,
            stream=stdout,
        )
    return exit_code


def _handle_shield(
    runtime: ShadowTraceRuntime,
    args: argparse.Namespace,
    *,
    json_output: bool,
    stdout: TextIO,
) -> int:
    key = validate_shield_key(args.shield_key)
    enabled = bool(args.on)
    shields = runtime.protection.set_shield(key, enabled)
    runtime.config_manager.save(runtime.config)
    payload = {
        "ok": True,
        "command": "shield",
        "shield": key,
        "enabled": enabled,
        "shields": shields,
        "exit_code": EXIT_OK,
    }
    if json_output:
        emit_json(payload, stream=stdout)
    else:
        state_word = "ENABLED" if enabled else "DISABLED"
        stdout.write(f"Shield '{key}' is now {state_word}.\n")
        stdout.flush()
    return EXIT_OK


def _handle_quarantine(
    runtime: ShadowTraceRuntime,
    args: argparse.Namespace,
    *,
    json_output: bool,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    action = args.q_action
    if action == "list":
        entries = runtime.protection.list_quarantined_files()
        payload = {
            "ok": True,
            "command": "quarantine.list",
            "count": len(entries),
            "entries": [e.to_dict() for e in entries],
            "exit_code": EXIT_OK,
        }
        if json_output:
            emit_json(payload, stream=stdout)
        else:
            rows = [
                [
                    e.quarantine_id,
                    f"{int(round(e.confidence * 100))}%",
                    e.original_path,
                    e.reason,
                    e.quarantined_at[:19],
                ]
                for e in entries
            ]
            emit_human_table(
                f"Quarantine Vault ({len(entries)} item(s))",
                ["Vault ID", "Confidence", "Original Path", "Reason", "Quarantined At"],
                rows,
                stream=stdout,
            )
        return EXIT_OK

    if action == "add":
        target = sanitize_path_arg(args.target, field_name="target")
        reason = sanitize_text_arg(args.reason, field_name="reason", max_length=300)
        confidence = validate_confidence(args.confidence)
        if not args.yes:
            return _emit_error(
                "Confirmation required: re-run with --yes to move this file into reversible quarantine.",
                json_output=json_output,
                stdout=stdout,
                stderr=stderr,
                code="confirmation_required",
            )
        entry = runtime.protection.quarantine_file(
            target,
            reason=reason,
            confidence=confidence,
            confirmed=True,
        )
        payload = {
            "ok": True,
            "command": "quarantine.add",
            "entry": entry.to_dict(),
            "exit_code": EXIT_OK,
        }
        if json_output:
            emit_json(payload, stream=stdout)
        else:
            stdout.write(
                f"Quarantined '{entry.original_path}' safely as '{entry.quarantine_id}' "
                f"(SHA-256: {entry.original_sha256[:12]}...).\n"
            )
            stdout.flush()
        return EXIT_OK

    if action == "restore":
        qid = validate_quarantine_id(args.quarantine_id)
        restore_to = sanitize_path_arg(args.restore_to, field_name="to") if args.restore_to else None
        dest = runtime.protection.restore_quarantined_file(
            qid,
            restore_to=restore_to,
            overwrite=bool(args.overwrite),
        )
        payload = {
            "ok": True,
            "command": "quarantine.restore",
            "quarantine_id": qid,
            "restored_path": str(dest),
            "exit_code": EXIT_OK,
        }
        if json_output:
            emit_json(payload, stream=stdout)
        else:
            stdout.write(f"Verified SHA-256 and restored '{qid}' to '{dest}'.\n")
            stdout.flush()
        return EXIT_OK

    return _emit_error("Unsupported quarantine subcommand.", json_output=json_output, stdout=stdout, stderr=stderr)


def _handle_chat(
    runtime: ShadowTraceRuntime,
    args: argparse.Namespace,
    *,
    json_output: bool,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    prompt = sanitize_text_arg(args.prompt, field_name="prompt", max_length=4000)
    scan_id = sanitize_text_arg(args.scan_id, field_name="scan_id", max_length=120) if args.scan_id else None

    def _on_delta(chunk: str) -> None:
        if not json_output:
            stdout.write(chunk)
            stdout.flush()

    resp = runtime.chatbot.ask_stream(
        [ChatMessage(role="user", text=prompt)],
        on_delta=_on_delta,
        active_view="cli",
        selected_scan_id=scan_id,
        shields=runtime.protection.get_shields_dict(),
    )
    if not json_output and resp.text:
        stdout.write("\n")
        stdout.flush()

    if resp.error:
        return _emit_error(resp.error, json_output=json_output, stdout=stdout, stderr=stderr, code="chat_error")

    if json_output:
        emit_json(
            {
                "ok": True,
                "command": "chat",
                "response": resp.text,
                "used_safe_mode": resp.used_safe_mode,
                "canceled": resp.canceled,
                "exit_code": EXIT_OK,
            },
            stream=stdout,
        )
    return EXIT_OK


def _get_level_manager(runtime: ShadowTraceRuntime) -> AdvancedSecurityLevelManager:
    cfg_dir = runtime.config_manager.path.parent
    return AdvancedSecurityLevelManager(cfg_dir / "security_levels.json")


def _handle_level(
    runtime: ShadowTraceRuntime,
    args: argparse.Namespace,
    *,
    json_output: bool,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    mgr = _get_level_manager(runtime)

    if args.show:
        snap = mgr.get_active_settings()
        preset = ADVANCED_LEVEL_PRESETS.get(snap.active_level)
        payload = {
            "ok": True,
            "command": "level.show",
            "active_level": snap.active_level.value,
            "gaming_silent_mode": snap.gaming_silent_mode,
            "pin_configured": snap.pin_configured,
            "performance_label": preset.performance_label if preset else "Custom",
            "settings": snap.settings.to_dict(),
            "recovery_notice": mgr.recovery_notice,
            "exit_code": EXIT_OK,
        }
        if json_output:
            emit_json(payload, stream=stdout)
        else:
            emit_human_kv(
                "ShadowTrace Security Level",
                [
                    ("Active Level", snap.active_level.value.upper()),
                    ("Performance Impact", preset.performance_label if preset else "Custom"),
                    ("Gaming / Silent Mode", "ON" if snap.gaming_silent_mode else "OFF"),
                    (
                        "Auto-Quarantine",
                        f"ON (>= {snap.settings.auto_quarantine_threshold}%)"
                        if snap.settings.auto_quarantine_enabled
                        else "OFF (Ask User)",
                    ),
                    ("Deep Learning", "ON" if snap.settings.deep_learning else "OFF"),
                    ("Archive Depth", str(snap.settings.archive_scan_depth)),
                ],
                stream=stdout,
            )
            if mgr.recovery_notice:
                stdout.write(f"Notice: {mgr.recovery_notice}\n")
                stdout.flush()
        return EXIT_OK

    try:
        audit = mgr.set_level(
            args.set_level,
            confirmed_lower=bool(args.yes),
            double_confirmed_lockdown=bool(args.yes and args.confirm_lockdown),
            pin=args.pin,
        )
    except DoubleConfirmationRequiredError as exc:
        return _emit_error(
            f"{exc.user_message} Re-run with both --yes and --confirm-lockdown.",
            json_output=json_output,
            stdout=stdout,
            stderr=stderr,
            code="lockdown_confirmation_required",
        )
    except LoweringConfirmationRequiredError as exc:
        return _emit_error(
            f"{exc.user_message} Re-run with --yes to confirm.",
            json_output=json_output,
            stdout=stdout,
            stderr=stderr,
            code="lowering_confirmation_required",
        )
    except PinRequiredError as exc:
        return _emit_error(
            exc.user_message,
            json_output=json_output,
            stdout=stdout,
            stderr=stderr,
            code="pin_required",
        )
    except (SecurityLevelError, ValueError) as exc:
        return _emit_error(str(exc), json_output=json_output, stdout=stdout, stderr=stderr, code="level_error")

    payload = {
        "ok": True,
        "command": "level.set",
        "previous_level": audit.previous_level.value,
        "active_level": audit.active_level.value,
        "toast_message": audit.toast_message,
        "voice_announcement": audit.voice_announcement,
        "changes": audit.changes,
        "timestamp": audit.timestamp,
        "exit_code": EXIT_OK,
    }
    if json_output:
        emit_json(payload, stream=stdout)
    else:
        stdout.write(f"{audit.toast_message}.\n")
        if audit.changes:
            stdout.write(f"Updated {len(audit.changes)} engine setting(s).\n")
        stdout.flush()
    return EXIT_OK


def _build_cli_shadow_assistant(runtime: ShadowTraceRuntime) -> ShadowLLMAssistant:
    cfg_dir = runtime.config_manager.path.parent
    llm_cfg_mgr = LLMConfigManager(cfg_dir / "llm_config.json")
    llm_cfg = llm_cfg_mgr.load()
    level_mgr = _get_level_manager(runtime)

    def _scan_summary() -> dict[str, Any]:
        snap = runtime.protection.get_status_snapshot()
        return {
            "backend_online": snap.backend_online,
            "active_shields": snap.active_shield_count,
            "total_shields": snap.total_shield_count,
            "security_level": level_mgr.get_active_settings().active_level.value,
            "quarantined_count": len(runtime.protection.list_quarantined_files()),
        }

    def _list_threats() -> list[dict[str, Any]]:
        return [
            {
                "quarantine_id": e.quarantine_id,
                "reason": e.reason,
                "confidence": e.confidence,
            }
            for e in runtime.protection.list_quarantined_files()
        ]

    dispatcher = ToolDispatcher(
        path_guard=runtime.path_guard,
        get_scan_summary_cb=_scan_summary,
        list_threats_cb=_list_threats,
    )
    return ShadowLLMAssistant(
        llm_cfg,
        tool_dispatcher=dispatcher,
        offline_chatbot=runtime.chatbot,
    )


def _handle_ask(
    runtime: ShadowTraceRuntime,
    args: argparse.Namespace,
    *,
    json_output: bool,
    stdout: TextIO,
    stderr: TextIO,
    stdin: Optional[TextIO] = None,
) -> int:
    assistant = _build_cli_shadow_assistant(runtime)
    force_offline = bool(args.offline or runtime.config.safe_mode)

    file_meta: Optional[dict[str, Any]] = None
    if args.file_path:
        safe_path = sanitize_path_arg(args.file_path, field_name="file")
        verdict = runtime.scanner.scan_file(
            safe_path,
            use_backend=not force_offline,
        )
        file_meta = build_safe_file_metadata(
            file_id=verdict.backend_scan_id or verdict.sha256[:16] or "local-scan",
            file_path=verdict.path,
            size_bytes=verdict.size_bytes,
            sha256=verdict.sha256,
            verdict=verdict.decision,
            risk_score=verdict.risk_score,
            indicators=verdict.reasons,
            corrupted=verdict.corrupted,
        )

    if args.repl:
        inp = stdin or sys.stdin
        if not json_output:
            stdout.write("Shadow AI Interactive Session (type 'exit' or Ctrl+C to quit)\n")
            stdout.flush()
        while True:
            try:
                if not json_output:
                    stdout.write("shadow> ")
                    stdout.flush()
                line = inp.readline()
                if not line:
                    break
                prompt = line.strip()
                if not prompt:
                    continue
                if prompt.lower() in ("exit", "quit", ":q"):
                    break
                reply = assistant.ask(
                    sanitize_text_arg(prompt, field_name="prompt", max_length=2000),
                    file_metadata=file_meta,
                    force_offline=force_offline,
                )
                if json_output:
                    emit_json(
                        {
                            "ok": True,
                            "command": "ask",
                            "mode": reply.mode,
                            "model_used": reply.model_used,
                            "response": reply.text,
                            "fallback_reason": reply.fallback_reason,
                            "pending_actions": [
                                {
                                    "tool_name": a.tool_name,
                                    "confirmation_prompt": a.confirmation_prompt,
                                }
                                for a in reply.pending_actions
                            ],
                        },
                        stream=stdout,
                    )
                else:
                    stdout.write(f"[{reply.mode}] {reply.text}\n")
                    stdout.flush()
            except KeyboardInterrupt:
                break
        return EXIT_OK

    if not args.prompt:
        return _emit_error(
            "Provide a question prompt or pass --repl for interactive mode.",
            json_output=json_output,
            stdout=stdout,
            stderr=stderr,
            code="missing_prompt",
        )

    prompt = sanitize_text_arg(args.prompt, field_name="prompt", max_length=2000)

    def _on_delta(chunk: str) -> None:
        if not json_output:
            stdout.write(chunk)
            stdout.flush()

    reply = assistant.ask(
        prompt,
        file_metadata=file_meta,
        detailed=file_meta is not None,
        force_offline=force_offline,
        on_delta=_on_delta,
    )
    if not json_output and reply.text:
        stdout.write("\n")
        if reply.pending_actions:
            for act in reply.pending_actions:
                stdout.write(f"[Confirmation required] {act.confirmation_prompt}\n")
        stdout.flush()

    if json_output:
        emit_json(
            {
                "ok": True,
                "command": "ask",
                "mode": reply.mode,
                "model_used": reply.model_used,
                "response": reply.text,
                "fallback_reason": reply.fallback_reason,
                "file_metadata": file_meta,
                "pending_actions": [
                    {
                        "tool_name": a.tool_name,
                        "validated_args": a.validated_args,
                        "confirmation_prompt": a.confirmation_prompt,
                    }
                    for a in reply.pending_actions
                ],
                "exit_code": EXIT_OK,
            },
            stream=stdout,
        )
    return EXIT_OK


def run_cli(
    argv: Optional[Sequence[str]] = None,
    *,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
    app_root: Optional[Path] = None,
) -> int:
    """Parse arguments, execute the requested CLI command, and return exact exit code (0/1/2)."""
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    parser = build_parser()

    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    json_requested = "--json" in raw_argv

    try:
        args = parser.parse_args(raw_argv)
    except SystemExit as exc:
        code = int(exc.code) if isinstance(exc.code, int) else EXIT_ERROR
        return EXIT_OK if code == 0 else EXIT_ERROR

    if getattr(args, "self_test", False) or args.command == "self-test":
        report = run_self_test(config_path=args.config_path)
        exit_code = EXIT_OK if report.ok else EXIT_ERROR
        if args.json_output:
            payload = report.to_dict()
            payload["exit_code"] = exit_code
            emit_json(payload, stream=out)
        else:
            rows = [[c.name, c.status.upper(), c.detail] for c in report.checks]
            emit_human_table(
                f"ShadowTrace Self-Test ({'PASS' if report.ok else 'FAIL'})",
                ["Check", "Status", "Detail"],
                rows,
                stream=out,
            )
        return exit_code

    if not args.command:
        return _emit_error(
            "No command provided. Use --help or --self-test.",
            json_output=args.json_output,
            stdout=out,
            stderr=err,
            code="missing_command",
        )

    if args.command == "gui":
        from ..gui import launch_gui

        return launch_gui(
            config_path=args.config_path,
            safe_mode=bool(args.safe_mode),
            disable_animations=bool(args.no_animations),
        )

    runtime = create_runtime(
        config_path=args.config_path,
        console_logging=False,
        app_root=app_root,
    )
    if args.safe_mode:
        runtime.config.safe_mode = True
        runtime.scanner._safe_mode = True
        runtime.chatbot._safe_mode = True

    try:
        if args.command == "status":
            return _handle_status(runtime, json_output=args.json_output, stdout=out)
        if args.command == "quick-scan":
            return _handle_quick_scan(runtime, json_output=args.json_output, stdout=out)
        if args.command == "scan":
            return _handle_scan(runtime, args, json_output=args.json_output, stdout=out, stderr=err)
        if args.command == "shield":
            return _handle_shield(runtime, args, json_output=args.json_output, stdout=out)
        if args.command == "quarantine":
            return _handle_quarantine(runtime, args, json_output=args.json_output, stdout=out, stderr=err)
        if args.command == "chat":
            return _handle_chat(runtime, args, json_output=args.json_output, stdout=out, stderr=err)
        if args.command == "ask":
            return _handle_ask(runtime, args, json_output=args.json_output, stdout=out, stderr=err)
        if args.command == "level":
            return _handle_level(runtime, args, json_output=args.json_output, stdout=out, stderr=err)
        return _emit_error(
            f"Unknown command: {args.command}",
            json_output=json_requested,
            stdout=out,
            stderr=err,
        )
    except (ValueError, ShadowTraceError, FileNotFoundError, PermissionError, OSError) as exc:
        return _emit_error(str(exc), json_output=args.json_output, stdout=out, stderr=err)
    finally:
        runtime.shutdown()


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Standard console script entrypoint."""
    return run_cli(argv)
