"""Single-file strict-CSP HTML Executive Evidence Report renderer."""

import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader

from entra_ai_audit.engine.rules import SEVERITY_RANK
from entra_ai_audit.mappings import (
    CYBER_ESSENTIALS_CLOUD_NOTE,
    CYBER_ESSENTIALS_FRAMEWORK_NAME,
    NIST_FRAMEWORK_NAME,
    OWASP_FRAMEWORK_NAME,
)
from entra_ai_audit.models.enums import Severity
from entra_ai_audit.models.findings import AuditReport
from entra_ai_audit.reporting.svg_graph import render_attack_path_svg, render_risk_gauge_svg

STRICT_CSP_CONTENT = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:;"

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"


def _build_compliance_matrix(report: AuditReport) -> list[dict[str, Any]]:
    """Group triggered findings by rule ID for the governance compliance table."""
    by_rule: dict[str, dict[str, Any]] = {}
    for finding in report.findings:
        entry = by_rule.get(finding.rule_id)
        if entry is None:
            owasp_items = [
                f"{m.control_id}: {m.control_name}"
                for m in finding.control_mappings
                if m.framework == OWASP_FRAMEWORK_NAME
            ]
            nist_items = [
                m.control_name
                for m in finding.control_mappings
                if m.framework == NIST_FRAMEWORK_NAME
            ]
            ce_items = [
                m.control_name
                for m in finding.control_mappings
                if m.framework == CYBER_ESSENTIALS_FRAMEWORK_NAME
            ]
            entry = {
                "rule_id": finding.rule_id,
                "title": finding.title,
                "severity": finding.severity.value,
                "count": 0,
                "remediation_id": finding.remediation_id,
                "owasp": ", ".join(owasp_items),
                "nist": ", ".join(nist_items),
                "cyber_essentials": ", ".join(ce_items),
            }
            by_rule[finding.rule_id] = entry
        entry["count"] += 1
    return sorted(
        by_rule.values(),
        key=lambda row: (SEVERITY_RANK[Severity(row["severity"])], row["rule_id"]),
    )


def render_html_report(report: AuditReport) -> str:
    """Render a self-contained single-file HTML Executive Evidence Report."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["pretty_json"] = lambda val: json.dumps(val, indent=2, sort_keys=True)

    template = env.get_template("executive_report.html.j2")
    risk_gauge_svg = render_risk_gauge_svg(
        report.risk_summary.risk_score,
        report.risk_summary.grade,
        report.risk_summary.posture_rating,
    )
    attack_path_svg = render_attack_path_svg(report.findings)
    compliance_rows = _build_compliance_matrix(report)

    return template.render(
        csp_content=STRICT_CSP_CONTENT,
        report=report,
        risk_gauge_svg=risk_gauge_svg,
        attack_path_svg=attack_path_svg,
        compliance_rows=compliance_rows,
        cyber_essentials_cloud_note=CYBER_ESSENTIALS_CLOUD_NOTE,
    )


def write_html_report(report: AuditReport, output_path: Path) -> Path:
    """Write the HTML Executive Evidence Report to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    html_content = render_html_report(report)
    output_path.write_text(html_content, encoding="utf-8")
    return output_path
