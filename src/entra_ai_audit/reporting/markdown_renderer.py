"""Markdown evidence report renderer for GitHub, pull requests, and ITSM tickets."""

import hashlib
import html
import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader

from entra_ai_audit.mappings import CYBER_ESSENTIALS_CLOUD_NOTE
from entra_ai_audit.models.enums import EdgeType, Severity
from entra_ai_audit.models.findings import AuditReport
from entra_ai_audit.reporting.html_renderer import TEMPLATES_DIR, _build_compliance_matrix


def html_escape(value: Any) -> str:
    """Escape HTML special characters and collapse newlines for inline HTML in Markdown."""
    text = "" if value is None else str(value)
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    return html.escape(text, quote=True)


def md_table_escape(value: Any) -> str:
    """Escape Markdown table pipe delimiters and line breaks for untrusted text."""
    text = "" if value is None else str(value)
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    return text.replace("|", "\\|")


def _mermaid_id(raw: str) -> str:
    """Generate a deterministic, collision-free Mermaid node ID using SHA-256."""
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"N_{digest}"


def _safe_mermaid_label(text: str) -> str:
    return text.replace('"', "'").replace("\r\n", " ").replace("\r", " ").replace("\n", " ")


def _build_mermaid_lines(report: AuditReport) -> list[str]:
    """Generate deterministic Mermaid flowchart LR lines for attack-path findings."""
    seen_edges: set[tuple[str, str, str]] = set()
    lines: list[str] = []
    for finding in report.findings:
        for edge in finding.attack_edges:
            src_id = _mermaid_id(edge.source_id)
            if edge.edge_type in (
                EdgeType.DERIVES_FROM_BLUEPRINT,
                EdgeType.DELEGATES_TO_PARENT,
                EdgeType.MEMBER_OF,
            ):
                tgt_id = _mermaid_id(edge.target_id)
                tgt_label = _safe_mermaid_label(edge.target_name)
                arrow_label = _safe_mermaid_label(edge.edge_type.value)
            else:
                tgt_id = _mermaid_id(f"{edge.target_id}_{edge.permission}")
                tgt_label = _safe_mermaid_label(f"{edge.target_name}: {edge.permission}")
                arrow_label = _safe_mermaid_label(edge.edge_type.value)
            key = (src_id, tgt_id, arrow_label)
            if key in seen_edges:
                continue
            seen_edges.add(key)
            src_label = _safe_mermaid_label(edge.source_name)
            lines.append(
                f'    {src_id}["{src_label}"] -->|"{arrow_label}"| {tgt_id}["{tgt_label}"]'
            )
    return sorted(lines)


def render_markdown_report(report: AuditReport) -> str:
    """Render the Markdown evidence report."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=False,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["pretty_json"] = lambda val: json.dumps(val, indent=2, sort_keys=True)
    env.filters["html_escape"] = html_escape
    env.filters["md_table_escape"] = md_table_escape

    template = env.get_template("audit_report.md.j2")
    grouped_findings = [
        (sev.value, [f for f in report.findings if f.severity == sev])
        for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
    ]

    return template.render(
        report=report,
        mermaid_lines=_build_mermaid_lines(report),
        grouped_findings=grouped_findings,
        compliance_rows=_build_compliance_matrix(report),
        cyber_essentials_cloud_note=CYBER_ESSENTIALS_CLOUD_NOTE,
    )


def write_markdown_report(report: AuditReport, output_path: Path) -> Path:
    """Write the Markdown evidence report to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_markdown_report(report), encoding="utf-8")
    return output_path
