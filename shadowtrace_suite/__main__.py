"""Package entrypoint allowing `python -m shadowtrace_suite ...`."""

from __future__ import annotations

from .cli.main import run_cli

if __name__ == "__main__":
    raise SystemExit(run_cli())
