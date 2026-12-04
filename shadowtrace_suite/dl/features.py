"""Static-only chunked feature extraction and input-shape validation (Rules B, E, G).

Never executes scanned files. Streams files in fixed chunks with size caps so
large binaries never spike RAM, and produces a strictly validated 12-float
feature vector suitable for both PyTorch and Safe-Mode heuristic scoring.
"""

from __future__ import annotations

import math
import os
from pathlib import Path
from typing import Sequence

from ..adapters.scanner_adapter import EICAR_SIGNATURE
from ..core.path_guard import to_os_readable_path

FEATURE_NAMES: tuple[str, ...] = (
    "log_size_norm",
    "shannon_entropy_norm",
    "printable_ascii_ratio",
    "null_byte_ratio",
    "high_byte_ratio",
    "suspicious_shell_density",
    "obfuscation_token_density",
    "network_sink_density",
    "env_secret_density",
    "install_hook_indicator",
    "max_line_length_norm",
    "eicar_or_corrupt_flag",
)
FEATURE_DIM = len(FEATURE_NAMES)

_SHELL_TOKENS = (b"curl ", b"| bash", b"| sh", b"child_process", b"subprocess", b"powershell", b"/bin/sh", b"cmd.exe")
_OBFUSCATION_TOKENS = (b"eval(", b"atob(", b"fromcharcode", b"base64", b"exec(", b"__import__(", b"unescape(")
_NETWORK_TOKENS = (b"http://", b"https://", b"fetch(", b"urllib", b"requests.", b"socket.", b"wget ")
_SECRET_TOKENS = (b"process.env", b"os.environ", b"aws_secret", b"github_token", b"npm_token", b"ssh/id_rsa", b".env")
_INSTALL_HOOK_TOKENS = (b"postinstall", b"preinstall", b"cmdclass", b"setup(", b"install_requires")


def validate_feature_vector(
    features: Sequence[float],
    *,
    expected_dim: int = FEATURE_DIM,
) -> list[float]:
    """Validate inference input shape and ensure every feature is a finite float."""
    if not isinstance(features, (list, tuple)):
        raise ValueError(f"Expected sequence of floats, got {type(features).__name__}.")
    if len(features) != expected_dim:
        raise ValueError(
            f"Invalid model input shape: expected {expected_dim} features, got {len(features)}."
        )
    cleaned: list[float] = []
    for idx, val in enumerate(features):
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise ValueError(f"Feature at index {idx} is not numeric: {val!r}.")
        fval = float(val)
        if math.isnan(fval) or math.isinf(fval):
            raise ValueError(f"Feature at index {idx} is NaN or infinite.")
        cleaned.append(fval)
    return cleaned


def _token_density(lower_sample: bytes, tokens: tuple[bytes, ...], denom_kb: float) -> float:
    hits = sum(lower_sample.count(tok) for tok in tokens)
    return min(1.0, hits / max(1.0, denom_kb * 2.0))


def extract_features_from_bytes(data: bytes, *, total_size_bytes: int | None = None) -> list[float]:
    """Compute the canonical 12-feature static vector from a bounded byte sample."""
    sample_len = len(data)
    size_for_log = total_size_bytes if total_size_bytes is not None else sample_len

    if sample_len == 0:
        return [0.0] * FEATURE_DIM

    counts = [0] * 256
    printable = 0
    nulls = 0
    high_bytes = 0
    for b in data:
        counts[b] += 1
        if 32 <= b <= 126 or b in (9, 10, 13):
            printable += 1
        if b == 0:
            nulls += 1
        if b >= 128:
            high_bytes += 1

    entropy = 0.0
    for c in counts:
        if c:
            p = c / sample_len
            entropy -= p * math.log2(p)

    lower = data.lower()
    denom_kb = max(1.0, sample_len / 1024.0)

    lines = data.splitlines()
    max_line = max((len(line) for line in lines), default=sample_len)
    max_line_norm = min(1.0, max_line / 2000.0)

    install_hit = 1.0 if any(tok in lower for tok in _INSTALL_HOOK_TOKENS) else 0.0
    eicar_hit = 1.0 if EICAR_SIGNATURE in data else 0.0

    vector = [
        round(min(1.0, math.log1p(max(0, size_for_log)) / 20.0), 6),
        round(min(1.0, entropy / 8.0), 6),
        round(printable / sample_len, 6),
        round(nulls / sample_len, 6),
        round(high_bytes / sample_len, 6),
        round(_token_density(lower, _SHELL_TOKENS, denom_kb), 6),
        round(_token_density(lower, _OBFUSCATION_TOKENS, denom_kb), 6),
        round(_token_density(lower, _NETWORK_TOKENS, denom_kb), 6),
        round(_token_density(lower, _SECRET_TOKENS, denom_kb), 6),
        install_hit,
        round(max_line_norm, 6),
        eicar_hit,
    ]
    return validate_feature_vector(vector)


def extract_file_features(
    file_path: str | Path,
    *,
    chunk_size_bytes: int = 65_536,
    max_sample_bytes: int = 262_144,
) -> list[float]:
    """Stream up to `max_sample_bytes` statically from disk without loading huge files into RAM."""
    path = Path(file_path)
    os_path = to_os_readable_path(path)
    stat = os.stat(os_path)
    chunks: list[bytes] = []
    collected = 0
    with open(os_path, "rb") as fh:
        while collected < max_sample_bytes:
            to_read = min(chunk_size_bytes, max_sample_bytes - collected)
            block = fh.read(to_read)
            if not block:
                break
            chunks.append(block)
            collected += len(block)
    return extract_features_from_bytes(b"".join(chunks), total_size_bytes=stat.st_size)


def heuristic_baseline_score(features: Sequence[float]) -> float:
    """Deterministic heuristic fallback score in [0.0, 1.0] if DL inference fails (Rule G)."""
    vec = validate_feature_vector(features)
    (
        _log_size,
        entropy_norm,
        _printable,
        _nulls,
        _high,
        shell_d,
        obf_d,
        net_d,
        sec_d,
        install_flag,
        max_line_norm,
        eicar_flag,
    ) = vec

    if eicar_flag >= 0.5:
        return 0.99

    raw = (
        0.30 * shell_d
        + 0.25 * obf_d
        + 0.15 * net_d
        + 0.15 * sec_d
        + 0.12 * install_flag
        + 0.10 * max(0.0, entropy_norm - 0.65) / 0.35
        + 0.08 * max_line_norm
    )
    # Compound malicious indicators (e.g., install hook + shell or obfuscation + network)
    if install_flag >= 0.5 and (shell_d > 0.1 or obf_d > 0.1):
        raw += 0.25
    if obf_d > 0.2 and net_d > 0.1:
        raw += 0.20

    return round(max(0.0, min(1.0, raw)), 4)
