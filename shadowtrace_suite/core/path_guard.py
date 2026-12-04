"""Path sanitization, traversal prevention, Unicode/long-path handling, and OS protection.

Guarantees ShadowTrace never scans or quarantines critical operating system
directories or its own application folder unless explicitly approved.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable, Optional

from .exceptions import PathValidationError, SystemPathBlockedError


_WINDOWS_PROTECTED_PREFIXES = (
    "c:\\windows",
    "c:\\windows\\system32",
    "c:\\windows\\syswow64",
    "c:\\program files",
    "c:\\program files (x86)",
    "c:\\programdata\\microsoft",
)

_POSIX_PROTECTED_PREFIXES = (
    "/bin",
    "/sbin",
    "/usr",
    "/etc",
    "/lib",
    "/lib64",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
    "/system",
    "/library",
)


def to_os_readable_path(path: Path) -> str:
    """Return an OS-safe path string supporting Windows extended-length paths (\\\\?\\).

    On POSIX systems this simply returns `os.fspath(path)`.
    On Windows, absolute paths >= 240 characters are prefixed with `\\\\?\\`
    (or `\\\\?\\UNC\\` for network shares) to avoid MAX_PATH (260) failures.
    """
    raw = os.fspath(path)
    if os.name != "nt":
        return raw
    if raw.startswith("\\\\?\\"):
        return raw
    if len(raw) >= 240:
        if raw.startswith("\\\\"):
            return "\\\\?\\UNC\\" + raw.lstrip("\\")
        return "\\\\?\\" + raw
    return raw


class PathGuard:
    """Validates file paths, blocks traversal/system folders, and enforces exclusions."""

    def __init__(
        self,
        *,
        app_root: Optional[Path] = None,
        allow_system_paths: bool = False,
        excluded_paths: Iterable[str] = (),
        excluded_extensions: Iterable[str] = (),
    ) -> None:
        self._app_root = (app_root or Path(__file__).resolve().parents[2]).resolve()
        self._allow_system_paths = allow_system_paths
        self._excluded_paths: list[Path] = []
        for entry in excluded_paths:
            cleaned = entry.strip()
            if cleaned and "\x00" not in cleaned:
                try:
                    self._excluded_paths.append(Path(cleaned).expanduser().resolve(strict=False))
                except OSError:
                    continue
        self._excluded_extensions = {
            ext.lower() if ext.startswith(".") else f".{ext.lower()}"
            for ext in excluded_extensions
            if isinstance(ext, str) and ext.strip()
        }

    @property
    def app_root(self) -> Path:
        return self._app_root

    def sanitize_path(
        self,
        raw_path: str | Path,
        *,
        base_dir: Optional[Path] = None,
        must_exist: bool = False,
    ) -> Path:
        """Validate, normalize, and optionally confine a path inside `base_dir`."""
        text = os.fspath(raw_path).strip()
        if not text:
            raise PathValidationError("Target path cannot be empty.")
        if "\x00" in text:
            raise PathValidationError("Target path contains an illegal null byte.")

        try:
            candidate = Path(text).expanduser()
            if base_dir is not None and not candidate.is_absolute():
                candidate = base_dir / candidate
            resolved = candidate.resolve(strict=False)
        except (OSError, RuntimeError, ValueError) as exc:
            raise PathValidationError(
                "Target path could not be normalized safely.",
                technical_detail=str(exc),
            ) from exc

        if base_dir is not None:
            resolved_base = base_dir.resolve(strict=False)
            try:
                resolved.relative_to(resolved_base)
            except ValueError as exc:
                raise PathValidationError(
                    "Path traversal blocked: target escapes the allowed workspace directory.",
                    technical_detail=f"{resolved} is outside {resolved_base}",
                ) from exc

        if must_exist:
            os_path = to_os_readable_path(resolved)
            if not os.path.exists(os_path):
                raise FileNotFoundError(f"Path does not exist: {resolved}")

        return resolved

    def is_protected_system_path(self, target: Path) -> bool:
        """Return True if `target` lies inside an OS critical directory or app root."""
        resolved = target.resolve(strict=False)

        # Always guard the ShadowTrace application directory itself.
        try:
            resolved.relative_to(self._app_root)
            return True
        except ValueError:
            pass

        normalized = str(resolved).lower()
        if os.name == "nt":
            win_norm = normalized.replace("/", "\\").rstrip("\\")
            for prefix in _WINDOWS_PROTECTED_PREFIXES:
                if win_norm == prefix or win_norm.startswith(prefix + "\\"):
                    return True
        else:
            posix_norm = normalized.rstrip("/")
            if posix_norm == "":
                return True
            for prefix in _POSIX_PROTECTED_PREFIXES:
                if posix_norm == prefix or posix_norm.startswith(prefix + "/"):
                    return True

        return False

    def assert_allowed_for_action(
        self,
        raw_path: str | Path,
        *,
        action: str = "scan",
        base_dir: Optional[Path] = None,
        must_exist: bool = False,
        override_system_guard: Optional[bool] = None,
    ) -> Path:
        """Sanitize a path and reject protected OS/application directories."""
        resolved = self.sanitize_path(raw_path, base_dir=base_dir, must_exist=must_exist)
        allow_sys = (
            self._allow_system_paths
            if override_system_guard is None
            else override_system_guard
        )
        if not allow_sys and self.is_protected_system_path(resolved):
            raise SystemPathBlockedError(
                f"Refused to {action} protected system or application path: '{resolved}'.",
                technical_detail="Enable explicit system-path override only when intentionally auditing.",
            )
        return resolved

    def is_excluded(self, target: Path) -> bool:
        """Return True if the file matches the user's exclusion paths or extensions."""
        resolved = target.resolve(strict=False)
        if resolved.suffix.lower() in self._excluded_extensions:
            return True
        for excluded in self._excluded_paths:
            try:
                resolved.relative_to(excluded)
                return True
            except ValueError:
                continue
        return False
