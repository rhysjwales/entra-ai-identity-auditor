"""Canonical deterministic JSON findings exporter."""

import json
from pathlib import Path

from entra_ai_audit.models.findings import AuditReport


def render_json_report(report: AuditReport) -> str:
    """Serialise an AuditReport into canonical indented JSON."""
    payload = report.model_dump(mode="json")
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def write_json_report(report: AuditReport, output_path: Path) -> Path:
    """Write canonical JSON findings to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_json_report(report), encoding="utf-8")
    return output_path
