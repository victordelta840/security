"""Generator for completely SAFE manual/automated test fixtures (Rule H).

Creates:
- Clean benign JavaScript file (`clean_sample.js`)
- Standard inert EICAR antivirus test string (`eicar_safe_test.txt`) — NOT real malware
- Deliberately truncated ZIP (`truncated_archive.zip`)
- Deliberately truncated PDF (`truncated_document.pdf`)
- Deliberately truncated PNG (`truncated_image.png`)
- Deliberately malformed JSON (`malformed_config.json`)
- Unicode-named benign file (`सुरक्षित_फ़ाइल_테스트.txt`)
"""

from __future__ import annotations

from pathlib import Path

from ..adapters.scanner_adapter import EICAR_SIGNATURE


def create_safe_fixtures(target_dir: str | Path) -> dict[str, Path]:
    """Write completely safe, non-malicious test files into `target_dir`."""
    out = Path(target_dir)
    out.mkdir(parents=True, exist_ok=True)

    files: dict[str, bytes] = {
        "README.txt": (
            b"ShadowTrace SAFE Test Fixtures\n"
            b"==============================\n"
            b"Every file in this folder is 100% inert and safe for testing.\n"
            b"- eicar_safe_test.txt: Standard EICAR antivirus test string (harmless ASCII).\n"
            b"- truncated_archive.zip / truncated_document.pdf / truncated_image.png / malformed_config.json:\n"
            b"  Deliberately truncated headers to verify corrupted-file detection.\n"
            b"- clean_sample.js: Clean benign source sample.\n"
        ),
        "clean_sample.js": (
            b"export function sum(values) {\n"
            b"  return values.reduce((acc, n) => acc + n, 0);\n"
            b"}\n"
        ),
        "eicar_safe_test.txt": EICAR_SIGNATURE,
        "truncated_archive.zip": b"PK\x03\x04\x14\x00\x00\x00\x08\x00truncated_payload_missing_eocd",
        "truncated_document.pdf": b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n",
        "truncated_image.png": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRtruncated_without_iend",
        "malformed_config.json": b'{"service": "demo", "threshold": 0.75, "broken": [1, 2,',
        "सुरक्षित_फ़ाइल_테스트.txt": b"Harmless Unicode filename verification payload.\n",
    }

    written: dict[str, Path] = {}
    for filename, content in files.items():
        fpath = out / filename
        fpath.write_bytes(content)
        written[filename] = fpath
    return written


if __name__ == "__main__":
    default_dir = Path(__file__).resolve().parent / "safe_fixtures"
    created = create_safe_fixtures(default_dir)
    print(f"Generated {len(created)} safe test fixtures in {default_dir}")
