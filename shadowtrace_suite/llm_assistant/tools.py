"""Whitelisted Claude tool definitions and strict server-side argument validation (Task 7).

Whitelisted tools ONLY:
- get_scan_summary()
- get_file_report(file_id)
- list_threats()
- start_scan(type, path)          -> requires user confirmation
- set_security_level(level)       -> requires user confirmation
- quarantine_file(file_id)        -> ALWAYS requires explicit confirmation
- restore_file(file_id)           -> requires user confirmation

There is NO delete tool, NO shell/command tool, and NO arbitrary file-read tool.
Every tool call is validated and logged to `logs/shadowtrace.log`.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from ..core.exceptions import ShadowTraceError
from ..core.path_guard import PathGuard
from .privacy import build_safe_file_metadata, redact_path, sanitize_untrusted_text

logger = logging.getLogger("shadowtrace.llm.tools")

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,80}$")
_VALID_SCAN_TYPES = ("quick", "file", "folder")
_VALID_LEVELS = ("basic", "standard", "advanced", "maximum", "lockdown")

CONFIRMATION_REQUIRED_TOOLS = frozenset(
    {
        "start_scan",
        "set_security_level",
        "quarantine_file",
        "restore_file",
    }
)


class ToolValidationError(ShadowTraceError):
    """Raised when an LLM requests an unknown tool or invalid/unsafe tool arguments."""


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "get_scan_summary",
        "description": "Get an overview of recent ShadowTrace scans, threat counts, and active protection status.",
        "input_schema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "get_file_report",
        "description": "Retrieve redacted metadata, engine verdict, risk score, and top indicators for a scanned file_id.",
        "input_schema": {
            "type": "object",
            "properties": {
                "file_id": {
                    "type": "string",
                    "description": "Identifier of a previously scanned file record.",
                }
            },
            "required": ["file_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_threats",
        "description": "List currently flagged threats (BLOCK/WARN) with redacted filenames and risk scores.",
        "input_schema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "start_scan",
        "description": "Request a ShadowTrace scan (quick, file, or folder). Always requires user confirmation.",
        "input_schema": {
            "type": "object",
            "properties": {
                "type": {
                    "type": "string",
                    "enum": list(_VALID_SCAN_TYPES),
                    "description": "Scan type: quick, file, or folder.",
                },
                "path": {
                    "type": "string",
                    "description": "Target file or folder path (optional when type is 'quick').",
                },
            },
            "required": ["type"],
            "additionalProperties": False,
        },
    },
    {
        "name": "set_security_level",
        "description": "Request switching ShadowTrace security level (basic, standard, advanced, maximum, lockdown). Requires user confirmation.",
        "input_schema": {
            "type": "object",
            "properties": {
                "level": {
                    "type": "string",
                    "enum": list(_VALID_LEVELS),
                    "description": "Target security level preset.",
                }
            },
            "required": ["level"],
            "additionalProperties": False,
        },
    },
    {
        "name": "quarantine_file",
        "description": "Request moving a flagged file into the reversible Quarantine Vault. ALWAYS requires explicit user confirmation.",
        "input_schema": {
            "type": "object",
            "properties": {
                "file_id": {
                    "type": "string",
                    "description": "Scanned file identifier to quarantine.",
                }
            },
            "required": ["file_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "restore_file",
        "description": "Request restoring a file from the Quarantine Vault with SHA-256 verification. Requires user confirmation.",
        "input_schema": {
            "type": "object",
            "properties": {
                "file_id": {
                    "type": "string",
                    "description": "Quarantine vault identifier (e.g., q-a1b2c3d4e5f6).",
                }
            },
            "required": ["file_id"],
            "additionalProperties": False,
        },
    },
]

WHITELISTED_TOOL_NAMES = frozenset(t["name"] for t in TOOL_DEFINITIONS)


@dataclass(slots=True)
class ToolCallOutcome:
    """Validated result of a single LLM tool invocation."""

    tool_name: str
    validated_args: dict[str, Any]
    status: str  # "executed" | "confirmation_required" | "rejected"
    confirmation_prompt: Optional[str] = None
    data: dict[str, Any] = field(default_factory=dict)


class ToolDispatcher:
    """Validates, logs, and executes ONLY the 7 whitelisted ShadowTrace tools."""

    def __init__(
        self,
        *,
        path_guard: Optional[PathGuard] = None,
        get_scan_summary_cb: Optional[Callable[[], dict[str, Any]]] = None,
        get_file_report_cb: Optional[Callable[[str], Optional[dict[str, Any]]]] = None,
        list_threats_cb: Optional[Callable[[], list[dict[str, Any]]]] = None,
        start_scan_cb: Optional[Callable[[str, Optional[str]], dict[str, Any]]] = None,
        set_level_cb: Optional[Callable[[str], dict[str, Any]]] = None,
        quarantine_cb: Optional[Callable[[str], dict[str, Any]]] = None,
        restore_cb: Optional[Callable[[str], dict[str, Any]]] = None,
    ) -> None:
        self._guard = path_guard or PathGuard()
        self._get_scan_summary_cb = get_scan_summary_cb
        self._get_file_report_cb = get_file_report_cb
        self._list_threats_cb = list_threats_cb
        self._start_scan_cb = start_scan_cb
        self._set_level_cb = set_level_cb
        self._quarantine_cb = quarantine_cb
        self._restore_cb = restore_cb

    def validate_arguments(self, tool_name: str, raw_args: Any) -> dict[str, Any]:
        """Strictly validate tool name and arguments against schemas (zero extra keys)."""
        if tool_name not in WHITELISTED_TOOL_NAMES:
            raise ToolValidationError(
                f"Tool '{tool_name}' is not in the whitelisted ShadowTrace tool set."
            )
        if raw_args is None:
            raw_args = {}
        if not isinstance(raw_args, dict):
            raise ToolValidationError(f"Arguments for '{tool_name}' must be a JSON object.")

        if tool_name in ("get_scan_summary", "list_threats"):
            if raw_args:
                raise ToolValidationError(f"Tool '{tool_name}' does not accept arguments.")
            return {}

        if tool_name in ("get_file_report", "quarantine_file", "restore_file"):
            extra = set(raw_args.keys()) - {"file_id"}
            if extra:
                raise ToolValidationError(f"Unexpected argument(s) for '{tool_name}': {sorted(extra)}")
            fid = str(raw_args.get("file_id", "")).strip()
            if not _SAFE_ID_RE.match(fid) or ".." in fid:
                raise ToolValidationError(f"Invalid file_id '{fid}' for '{tool_name}'.")
            return {"file_id": fid}

        if tool_name == "set_security_level":
            extra = set(raw_args.keys()) - {"level"}
            if extra:
                raise ToolValidationError(f"Unexpected argument(s) for 'set_security_level': {sorted(extra)}")
            lvl = str(raw_args.get("level", "")).strip().lower()
            if lvl not in _VALID_LEVELS:
                raise ToolValidationError(
                    f"Invalid security level '{lvl}'. Expected one of: {', '.join(_VALID_LEVELS)}."
                )
            return {"level": lvl}

        if tool_name == "start_scan":
            extra = set(raw_args.keys()) - {"type", "path"}
            if extra:
                raise ToolValidationError(f"Unexpected argument(s) for 'start_scan': {sorted(extra)}")
            scan_type = str(raw_args.get("type", "")).strip().lower()
            if scan_type not in _VALID_SCAN_TYPES:
                raise ToolValidationError(
                    f"Invalid scan type '{scan_type}'. Expected one of: {', '.join(_VALID_SCAN_TYPES)}."
                )
            raw_path = raw_args.get("path")
            if scan_type == "quick":
                return {"type": "quick", "path": None}
            if not isinstance(raw_path, str) or not raw_path.strip():
                raise ToolValidationError(f"Scan type '{scan_type}' requires a non-empty 'path'.")
            if ".." in raw_path or "\x00" in raw_path:
                raise ToolValidationError("Path traversal or null bytes are forbidden in start_scan.")
            # Verify not a protected system path via PathGuard
            resolved = self._guard.assert_allowed_for_action(raw_path, action="scan", must_exist=False)
            return {"type": scan_type, "path": str(resolved)}

        raise ToolValidationError(f"Unhandled tool '{tool_name}'.")

    def invoke(
        self,
        tool_name: str,
        raw_args: Any,
        *,
        confirmed: bool = False,
    ) -> ToolCallOutcome:
        """Validate, log, enforce confirmation gates, and execute whitelisted tools."""
        args = self.validate_arguments(tool_name, raw_args)
        redacted_log_args = {
            k: (redact_path(v) if k == "path" and v else v) for k, v in args.items()
        }
        logger.info(
            "LLM tool request: tool=%s args=%s confirmed=%s",
            tool_name,
            redacted_log_args,
            confirmed,
        )

        # Mandatory confirmation gate for any state-changing or destructive action
        if tool_name in CONFIRMATION_REQUIRED_TOOLS and not confirmed:
            prompt = self._build_confirmation_prompt(tool_name, args)
            logger.info("LLM tool awaiting user confirmation: tool=%s prompt=%s", tool_name, prompt)
            return ToolCallOutcome(
                tool_name=tool_name,
                validated_args=args,
                status="confirmation_required",
                confirmation_prompt=prompt,
                data={"pending": True, "message": prompt},
            )

        # Read-only tools
        if tool_name == "get_scan_summary":
            data = self._get_scan_summary_cb() if self._get_scan_summary_cb else {"total_scans": 0, "threats": 0}
            return ToolCallOutcome(tool_name=tool_name, validated_args=args, status="executed", data=data)

        if tool_name == "get_file_report":
            report = self._get_file_report_cb(args["file_id"]) if self._get_file_report_cb else None
            if report is None:
                return ToolCallOutcome(
                    tool_name=tool_name,
                    validated_args=args,
                    status="executed",
                    data={"found": False, "error": f"No scan report found for '{args['file_id']}'."},
                )
            # Ensure metadata is strictly safe/redacted even if callback supplied raw fields
            safe_meta = (
                report
                if "redacted_path" in report and "engine_verdict" in report
                else build_safe_file_metadata(
                    file_id=args["file_id"],
                    file_path=report.get("path", "unknown"),
                    size_bytes=int(report.get("size_bytes", 0)),
                    sha256=str(report.get("sha256", "")),
                    verdict=str(report.get("decision", report.get("verdict", "UNKNOWN"))),
                    risk_score=float(report.get("risk_score", 0.0)),
                    indicators=report.get("reasons", report.get("indicators", [])),
                    entropy=report.get("entropy"),
                    flagged_imports=report.get("flagged_imports", []),
                    corrupted=bool(report.get("corrupted", False)),
                    dl_score=report.get("dl_score"),
                )
            )
            return ToolCallOutcome(tool_name=tool_name, validated_args=args, status="executed", data=safe_meta)

        if tool_name == "list_threats":
            threats = self._list_threats_cb() if self._list_threats_cb else []
            return ToolCallOutcome(
                tool_name=tool_name,
                validated_args=args,
                status="executed",
                data={"count": len(threats), "threats": threats[:25]},
            )

        # Confirmed action tools
        if tool_name == "start_scan":
            res = (
                self._start_scan_cb(args["type"], args.get("path"))
                if self._start_scan_cb
                else {"started": True, "type": args["type"]}
            )
            return ToolCallOutcome(tool_name=tool_name, validated_args=args, status="executed", data=res)

        if tool_name == "set_security_level":
            res = (
                self._set_level_cb(args["level"])
                if self._set_level_cb
                else {"updated": True, "level": args["level"]}
            )
            return ToolCallOutcome(tool_name=tool_name, validated_args=args, status="executed", data=res)

        if tool_name == "quarantine_file":
            res = (
                self._quarantine_cb(args["file_id"])
                if self._quarantine_cb
                else {"quarantined": False, "error": "Quarantine handler not bound."}
            )
            return ToolCallOutcome(tool_name=tool_name, validated_args=args, status="executed", data=res)

        if tool_name == "restore_file":
            res = (
                self._restore_cb(args["file_id"])
                if self._restore_cb
                else {"restored": False, "error": "Restore handler not bound."}
            )
            return ToolCallOutcome(tool_name=tool_name, validated_args=args, status="executed", data=res)

        raise ToolValidationError(f"Tool '{tool_name}' could not be dispatched.")

    @staticmethod
    def _build_confirmation_prompt(tool_name: str, args: dict[str, Any]) -> str:
        if tool_name == "quarantine_file":
            return f"Shadow wants to quarantine 1 file ({sanitize_untrusted_text(args['file_id'], max_length=64)}). Allow?"
        if tool_name == "restore_file":
            return f"Shadow wants to restore quarantined item ({sanitize_untrusted_text(args['file_id'], max_length=64)}). Allow?"
        if tool_name == "set_security_level":
            return f"Shadow wants to change your security level to {args['level'].title()}. Allow?"
        if tool_name == "start_scan":
            target = redact_path(args["path"]) if args.get("path") else "system health"
            return f"Shadow wants to start a {args['type']} scan ({target}). Allow?"
        return f"Shadow wants to run {tool_name}. Allow?"
