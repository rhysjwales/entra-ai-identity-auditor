"""Deterministic UTF-8 CSV findings exporter."""

import csv
import io
from pathlib import Path

from entra_ai_audit.engine.rules import SEVERITY_RANK
from entra_ai_audit.mappings import (
    CYBER_ESSENTIALS_FRAMEWORK_NAME,
    NIST_FRAMEWORK_NAME,
    OWASP_FRAMEWORK_NAME,
)
from entra_ai_audit.models.findings import AuditFinding, AuditReport

CSV_COLUMNS: tuple[str, ...] = (
    "finding_id",
    "rule_id",
    "severity",
    "title",
    "subject_name",
    "subject_type",
    "owasp_agentic",
    "nist_nccoe",
    "cyber_essentials",
    "remediation_id",
)


def _format_owasp(finding: AuditFinding) -> str:
    return "; ".join(
        f"{m.control_id}: {m.control_name}"
        for m in finding.control_mappings
        if m.framework == OWASP_FRAMEWORK_NAME
    )


def _format_nist(finding: AuditFinding) -> str:
    return "; ".join(
        m.control_name for m in finding.control_mappings if m.framework == NIST_FRAMEWORK_NAME
    )


def _format_cyber_essentials(finding: AuditFinding) -> str:
    return "; ".join(
        m.control_name
        for m in finding.control_mappings
        if m.framework == CYBER_ESSENTIALS_FRAMEWORK_NAME
    )


def render_csv_report(report: AuditReport) -> str:
    """Serialise AuditReport findings into a deterministic UTF-8 CSV string."""
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=list(CSV_COLUMNS),
        quoting=csv.QUOTE_MINIMAL,
        lineterminator="\n",
    )
    writer.writeheader()

    ordered_findings = sorted(
        report.findings,
        key=lambda f: (SEVERITY_RANK[f.severity], f.rule_id, f.subject_id, f.finding_id),
    )
    for finding in ordered_findings:
        writer.writerow(
            {
                "finding_id": finding.finding_id,
                "rule_id": finding.rule_id,
                "severity": finding.severity.value,
                "title": finding.title,
                "subject_name": finding.subject_name,
                "subject_type": finding.subject_type.value,
                "owasp_agentic": _format_owasp(finding),
                "nist_nccoe": _format_nist(finding),
                "cyber_essentials": _format_cyber_essentials(finding),
                "remediation_id": finding.remediation_id,
            }
        )

    return buf.getvalue()


def write_csv_report(report: AuditReport, output_path: Path) -> Path:
    """Write deterministic UTF-8 CSV findings to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_csv_report(report), encoding="utf-8", newline="")
    return output_path
