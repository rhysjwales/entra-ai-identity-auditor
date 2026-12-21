"""Renderers for before-and-after diff reports (JSON, Markdown, strict-CSP HTML, CSV)."""

import csv
import io
import json
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from entra_ai_audit.engine.diff import DiffReport
from entra_ai_audit.reporting.csv_renderer import (
    CSV_COLUMNS,
    _format_cyber_essentials,
    _format_nist,
    _format_owasp,
    sanitise_csv_cell,
)
from entra_ai_audit.reporting.html_renderer import STRICT_CSP_CONTENT, TEMPLATES_DIR
from entra_ai_audit.reporting.markdown_renderer import html_escape, md_table_escape
from entra_ai_audit.reporting.svg_graph import render_risk_gauge_svg

DIFF_CSV_COLUMNS: tuple[str, ...] = ("diff_status", *CSV_COLUMNS)


def render_diff_json(diff_report: DiffReport) -> str:
    """Serialise a DiffReport into canonical indented JSON."""
    payload = diff_report.model_dump(mode="json")
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def write_diff_json(diff_report: DiffReport, output_path: Path) -> Path:
    """Write canonical JSON diff output to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_diff_json(diff_report), encoding="utf-8")
    return output_path


def render_diff_markdown(diff_report: DiffReport) -> str:
    """Render the before-and-after diff report in Markdown."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=False,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["html_escape"] = html_escape
    env.filters["md_table_escape"] = md_table_escape
    template = env.get_template("diff_report.md.j2")
    severities = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    return template.render(
        diff=diff_report,
        severities=severities,
        category_pairs=list(
            zip(
                diff_report.baseline_category_scores,
                diff_report.current_category_scores,
                strict=True,
            )
        ),
    )


def write_diff_markdown(diff_report: DiffReport, output_path: Path) -> Path:
    """Write the Markdown diff report to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_diff_markdown(diff_report), encoding="utf-8")
    return output_path


def render_diff_html(diff_report: DiffReport) -> str:
    """Render a self-contained, zero-JS, strict-CSP HTML before-and-after diff report."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["pretty_json"] = lambda val: json.dumps(val, indent=2, sort_keys=True)

    template = env.get_template("diff_report.html.j2")
    baseline_gauge_svg = render_risk_gauge_svg(
        diff_report.baseline_risk_score,
        diff_report.baseline_grade,
        diff_report.baseline_posture_rating,
    )
    current_gauge_svg = render_risk_gauge_svg(
        diff_report.current_risk_score,
        diff_report.current_grade,
        diff_report.current_posture_rating,
    )
    severities = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

    return template.render(
        csp_content=STRICT_CSP_CONTENT,
        diff=diff_report,
        baseline_gauge_svg=baseline_gauge_svg,
        current_gauge_svg=current_gauge_svg,
        severities=severities,
        category_pairs=list(
            zip(
                diff_report.baseline_category_scores,
                diff_report.current_category_scores,
                strict=True,
            )
        ),
    )


def write_diff_html(diff_report: DiffReport, output_path: Path) -> Path:
    """Write the strict-CSP HTML diff report to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_diff_html(diff_report), encoding="utf-8")
    return output_path


def render_diff_csv(diff_report: DiffReport) -> str:
    """Serialise diff findings into deterministic UTF-8 CSV with a leading diff_status column."""
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=list(DIFF_CSV_COLUMNS),
        quoting=csv.QUOTE_MINIMAL,
        lineterminator="\n",
    )
    writer.writeheader()

    groups = (
        ("NEW", diff_report.new_findings),
        ("REMEDIATED", diff_report.remediated_findings),
        ("PERSISTENT", diff_report.persistent_findings),
    )
    for status, findings in groups:
        for finding in findings:
            raw_row = {
                "diff_status": status,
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
            writer.writerow({k: sanitise_csv_cell(v) for k, v in raw_row.items()})
    return buf.getvalue()


def write_diff_csv(diff_report: DiffReport, output_path: Path) -> Path:
    """Write the CSV diff report to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_diff_csv(diff_report), encoding="utf-8", newline="")
    return output_path
