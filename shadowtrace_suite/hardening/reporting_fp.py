"""Task 9.11: Reporting, Allow-List (Hash/Signer), False-Positive Control & Safe Test Lab."""

from __future__ import annotations

import csv
import html
import json
import os
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


@dataclass(frozen=True, slots=True)
class DetectionAuditEvent:
    timestamp: str
    file_path: str
    sha256: str
    decision: str
    risk_score_0_100: float
    action_taken: str
    layers: str


@dataclass(frozen=True, slots=True)
class FalsePositiveReport:
    report_id: str
    timestamp: str
    file_name: str
    sha256: str
    original_decision: str
    user_note: str


class ReportingAndFalsePositiveManager:
    """Manages hash/signer allow-lists, false-positive tickets, audit logs, and CSV/HTML reports."""

    def __init__(self, data_dir: str | Path) -> None:
        self._dir = Path(data_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._allowlist_file = self._dir / "allowlist.json"
        self._audit_file = self._dir / "detection_audit.jsonl"
        self._fp_file = self._dir / "false_positives.jsonl"
        self._lock = threading.RLock()
        self._hashes: set[str] = set()
        self._signers: set[str] = set()
        self._load_allowlist()

    # ------------------------------------------------------------------
    # Allow-list by SHA-256 Hash or Trusted Signer
    # ------------------------------------------------------------------
    def add_allowed_hash(self, sha256: str) -> None:
        with self._lock:
            self._hashes.add(sha256.strip().lower())
            self._save_allowlist_locked()

    def add_allowed_signer(self, signer_cn: str) -> None:
        with self._lock:
            self._signers.add(signer_cn.strip().lower())
            self._save_allowlist_locked()

    def is_allowed(self, *, sha256: Optional[str] = None, signer_cn: Optional[str] = None) -> bool:
        with self._lock:
            if sha256 and sha256.strip().lower() in self._hashes:
                return True
            if signer_cn and signer_cn.strip().lower() in self._signers:
                return True
            return False

    # ------------------------------------------------------------------
    # Detection Audit Log & False-Positive Reporting
    # ------------------------------------------------------------------
    def log_detection(
        self,
        *,
        file_path: str,
        sha256: str,
        decision: str,
        risk_score_0_100: float,
        action_taken: str,
        layers: str = "",
    ) -> DetectionAuditEvent:
        evt = DetectionAuditEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            file_path=file_path,
            sha256=sha256,
            decision=decision,
            risk_score_0_100=round(float(risk_score_0_100), 1),
            action_taken=action_taken,
            layers=layers,
        )
        with self._lock:
            with self._audit_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(evt)) + "\n")
        return evt

    def query_detections(
        self,
        *,
        since_iso: Optional[str] = None,
        until_iso: Optional[str] = None,
        decision: Optional[str] = None,
    ) -> list[DetectionAuditEvent]:
        if not self._audit_file.exists():
            return []
        events: list[DetectionAuditEvent] = []
        with self._lock:
            for line in self._audit_file.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    raw = json.loads(line)
                    evt = DetectionAuditEvent(**raw)
                except (json.JSONDecodeError, TypeError):
                    continue
                if since_iso and evt.timestamp < since_iso:
                    continue
                if until_iso and evt.timestamp > until_iso:
                    continue
                if decision and evt.decision.upper() != decision.upper():
                    continue
                events.append(evt)
        return events

    def report_false_positive(
        self,
        *,
        file_name: str,
        sha256: str,
        original_decision: str,
        user_note: str,
        add_to_allowlist: bool = False,
    ) -> FalsePositiveReport:
        now = datetime.now(timezone.utc)
        rep = FalsePositiveReport(
            report_id=f"fp-{now.strftime('%Y%m%d%H%M%S')}-{sha256[:8]}",
            timestamp=now.isoformat(),
            file_name=file_name,
            sha256=sha256.strip().lower(),
            original_decision=original_decision,
            user_note=user_note.strip()[:500],
        )
        with self._lock:
            with self._fp_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(rep)) + "\n")
            if add_to_allowlist and sha256:
                self._hashes.add(rep.sha256)
                self._save_allowlist_locked()
        return rep

    # ------------------------------------------------------------------
    # Report Export (CSV and Printable HTML/PDF-ready Report)
    # ------------------------------------------------------------------
    def export_csv(self, output_path: str | Path, events: list[DetectionAuditEvent]) -> Path:
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["Timestamp", "File Path", "SHA-256", "Decision", "Risk Score", "Action Taken", "Layers"])
            for e in events:
                writer.writerow(
                    [e.timestamp, e.file_path, e.sha256, e.decision, e.risk_score_0_100, e.action_taken, e.layers]
                )
        return dest

    def export_html_report(self, output_path: str | Path, events: list[DetectionAuditEvent]) -> Path:
        """Export a clean print-to-PDF-ready HTML report with strict HTML escaping."""
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        rows = []
        for e in events:
            rows.append(
                "<tr>"
                f"<td>{html.escape(e.timestamp[:19])}</td>"
                f"<td>{html.escape(e.file_path)}</td>"
                f"<td>{html.escape(e.decision)}</td>"
                f"<td>{e.risk_score_0_100:.1f}%</td>"
                f"<td>{html.escape(e.action_taken)}</td>"
                f"<td>{html.escape(e.layers)}</td>"
                "</tr>"
            )
        doc = (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>ShadowTrace Security Report</title>"
            "<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#111827;}"
            "table{border-collapse:collapse;width:100%;}th,td{border:1px solid #d1d5db;padding:8px;text-align:left;}"
            "th{background:#f3f4f6;}</style></head><body>"
            "<h1>ShadowTrace Detection &amp; Audit Report</h1>"
            f"<p>Generated: {html.escape(datetime.now(timezone.utc).isoformat())} | Total events: {len(events)}</p>"
            "<table><thead><tr><th>Timestamp</th><th>File</th><th>Decision</th><th>Risk</th><th>Action</th><th>Layers</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></body></html>"
        )
        dest.write_text(doc, encoding="utf-8")
        return dest

    @staticmethod
    def create_safe_test_lab(lab_dir: str | Path) -> dict[str, Path]:
        """Generate harmless local verification fixtures (never real malware) for user testing."""
        root = Path(lab_dir)
        root.mkdir(parents=True, exist_ok=True)
        eicar = root / "eicar_harmless_test.txt"
        eicar.write_text(
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            encoding="ascii",
        )
        clean = root / "clean_readme.txt"
        clean.write_text("ShadowTrace clean verification fixture.\n", encoding="utf-8")
        corrupted = root / "corrupted_sample.pdf"
        corrupted.write_bytes(b"%PDF-1.7\n%truncated-without-eof")
        return {"eicar": eicar, "clean": clean, "corrupted": corrupted}

    def _load_allowlist(self) -> None:
        if not self._allowlist_file.exists():
            return
        try:
            raw = json.loads(self._allowlist_file.read_text(encoding="utf-8"))
            self._hashes = {str(h).lower() for h in raw.get("hashes", [])}
            self._signers = {str(s).lower() for s in raw.get("signers", [])}
        except (json.JSONDecodeError, OSError):
            pass

    def _save_allowlist_locked(self) -> None:
        payload = {"hashes": sorted(self._hashes), "signers": sorted(self._signers)}
        tmp = self._allowlist_file.with_name(f"{self._allowlist_file.name}.tmp")
        tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, self._allowlist_file)
