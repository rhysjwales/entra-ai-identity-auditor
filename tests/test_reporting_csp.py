"""Tests for strict-CSP single-file HTML, inline SVG, Markdown, and JSON reports."""

import csv
import io
import json
import re

from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.models.enums import EdgeType, PrincipalType, RiskCategory, Severity
from entra_ai_audit.models.findings import AuditFinding
from entra_ai_audit.models.permissions import PermissionEdge
from entra_ai_audit.models.snapshot import TenantMetadata, TenantSnapshot
from entra_ai_audit.reporting.csv_renderer import render_csv_report
from entra_ai_audit.reporting.html_renderer import STRICT_CSP_CONTENT, render_html_report
from entra_ai_audit.reporting.json_renderer import render_json_report
from entra_ai_audit.reporting.markdown_renderer import _mermaid_id, render_markdown_report


def test_html_report_enforces_strict_csp_and_zero_external_assets(
    demo_snapshot: TenantSnapshot,
) -> None:
    report = run_audit(demo_snapshot)
    html = render_html_report(report)

    expected_meta = f'<meta http-equiv="Content-Security-Policy" content="{STRICT_CSP_CONTENT}">'
    assert expected_meta in html
    assert "<script" not in html.lower()
    assert re.search(r"\son[a-z]+\s*=", html, flags=re.IGNORECASE) is None

    # Zero external http:// or https:// asset loads anywhere in the HTML
    assert "http://" not in html.lower()
    assert "https://" not in html.lower()

    # Inline SVG gauge and blast-radius attack-path graph
    assert html.lower().count("<svg") >= 2
    assert "Attack-Path and Blast-Radius Graph" in html

    # Pure-CSS severity filters and native <details> disclosure
    assert 'name="sev-filter"' in html
    assert "<details>" in html
    assert "<summary>" in html
    assert "@media print" in html
    assert "prefers-color-scheme: dark" in html

    # Verified standards strings present; no invented SP 1800- IDs
    assert "ASI03: Identity and Privilege Abuse" in html
    assert "Scoped Authorization &amp; Delegation" in html
    assert "User access control" in html
    assert "SP 1800-" not in html


def test_html_report_clean_tenant_renders_clean_svg_banner(
    base_metadata: TenantMetadata,
) -> None:
    clean_snapshot = TenantSnapshot(metadata=base_metadata)
    report = run_audit(clean_snapshot)
    html = render_html_report(report)

    assert STRICT_CSP_CONTENT in html
    assert "No Transitive Escalation or High-Privilege Attack Paths Detected" in html
    assert "<script" not in html.lower()


def test_html_report_autoescapes_untrusted_display_names(
    base_metadata: TenantMetadata,
) -> None:
    xss_meta = base_metadata.model_copy(
        update={"tenant_display_name": 'Evil <script>alert("xss")</script> Ltd'}
    )
    report = run_audit(TenantSnapshot(metadata=xss_meta))
    html = render_html_report(report)
    assert "<script" not in html.lower()
    assert "&lt;script&gt;" in html


def test_markdown_and_json_reports_contain_expected_sections(
    demo_snapshot: TenantSnapshot,
) -> None:
    report = run_audit(demo_snapshot)
    md = render_markdown_report(report)
    raw_json = render_json_report(report)

    assert "Severn Valley Logistics Ltd" in md
    assert "```mermaid" in md
    assert "flowchart LR" in md
    assert "NHI-001" in md
    assert "ASI03: Identity and Privilege Abuse" in md
    assert "SP 1800-" not in md

    parsed = json.loads(raw_json)
    assert parsed["risk_summary"]["risk_score"] == 97
    assert parsed["risk_summary"]["v1_nhi_score"] == 98
    assert len(parsed["findings"]) == 33


def test_mermaid_node_ids_do_not_collide_for_same_resource_guid(
    base_metadata: TenantMetadata,
) -> None:
    graph_guid = "00000003-0000-0000-c000-000000000000"
    id_mail = _mermaid_id(f"{graph_guid}_Mail.ReadWrite")
    id_role = _mermaid_id(f"{graph_guid}_RoleManagement.ReadWrite.Directory")
    assert id_mail != id_role
    assert id_mail.startswith("N_") and len(id_mail) == 14
    assert id_role.startswith("N_") and len(id_role) == 14
    # Deterministic across calls
    assert id_mail == _mermaid_id(f"{graph_guid}_Mail.ReadWrite")

    clean_report = run_audit(TenantSnapshot(metadata=base_metadata))
    finding = AuditFinding(
        finding_id="FND-NHI-003-mermaid",
        rule_id="NHI-003",
        title="Direct Over-Privileged Application Permission on NHI",
        severity=Severity.CRITICAL,
        category=RiskCategory.PRIVILEGE_CONSENT,
        subject_id="sp-1",
        subject_name="Dual Role SP",
        subject_type=PrincipalType.SERVICE_PRINCIPAL,
        summary="Holds two Graph permissions.",
        remediation_id="REM-003",
        attack_edges=(
            PermissionEdge(
                source_id="sp-1",
                source_name="Dual Role SP",
                source_type=PrincipalType.SERVICE_PRINCIPAL,
                target_id=graph_guid,
                target_name="Microsoft Graph",
                target_type=PrincipalType.RESOURCE_API,
                edge_type=EdgeType.HAS_APP_ROLE,
                permission="Mail.ReadWrite",
                evidence_ref="ar-1",
            ),
            PermissionEdge(
                source_id="sp-1",
                source_name="Dual Role SP",
                source_type=PrincipalType.SERVICE_PRINCIPAL,
                target_id=graph_guid,
                target_name="Microsoft Graph",
                target_type=PrincipalType.RESOURCE_API,
                edge_type=EdgeType.HAS_APP_ROLE,
                permission="RoleManagement.ReadWrite.Directory",
                evidence_ref="ar-2",
            ),
        ),
    )
    md = render_markdown_report(clean_report.model_copy(update={"findings": (finding,)}))
    assert f'{id_mail}["Microsoft Graph: Mail.ReadWrite"]' in md
    assert f'{id_role}["Microsoft Graph: RoleManagement.ReadWrite.Directory"]' in md


def test_markdown_escapes_html_in_summary_and_pipes_in_tables(
    base_metadata: TenantMetadata,
) -> None:
    clean_report = run_audit(TenantSnapshot(metadata=base_metadata))
    finding = AuditFinding(
        finding_id="FND-NHI-003-xss",
        rule_id="NHI-003",
        title="Direct Role | Test\nTitle",
        severity=Severity.CRITICAL,
        category=RiskCategory.PRIVILEGE_CONSENT,
        subject_id="sp-xss",
        subject_name='<img src=x onerror=alert(1)> | Bot\nInjected',
        subject_type=PrincipalType.SERVICE_PRINCIPAL,
        summary="Summary with | pipe\nand newline.",
        remediation_id="REM-003",
    )
    md = render_markdown_report(clean_report.model_copy(update={"findings": (finding,)}))
    # Inside <summary>, raw HTML tags must be escaped
    summary_lines = [ln for ln in md.splitlines() if ln.startswith("<summary>")]
    assert len(summary_lines) == 1
    assert "<img" not in summary_lines[0]
    assert "&lt;img src=x onerror=alert(1)&gt;" in summary_lines[0]
    assert "\n" not in summary_lines[0]
    # Compliance table row must escape pipes and newlines in title
    assert "Direct Role \\| Test Title" in md


def test_not_evaluated_checks_render_in_html_markdown_json_and_csv(
    base_metadata: TenantMetadata,
) -> None:
    meta = base_metadata.model_copy(
        update={
            "sign_in_telemetry_available": False,
            "entra_p2_enabled": False,
            "workload_id_premium_enabled": False,
            "collection_status": {"sp_sign_in_activities": "telemetry_unavailable"},
        }
    )
    report = run_audit(TenantSnapshot(metadata=meta))

    # JSON output carries check_evaluations with NOT_EVALUATED status and reasons
    parsed_json = json.loads(render_json_report(report))
    assert parsed_json["sign_in_telemetry_available"] is False
    assert parsed_json["entra_p2_enabled"] is False
    evals_by_rule = {e["rule_id"]: e for e in parsed_json["check_evaluations"]}
    assert evals_by_rule["NHI-010"]["status"] == "NOT_EVALUATED"
    assert evals_by_rule["NHI-010"]["reason"] == "telemetry_unavailable"
    assert evals_by_rule["PIM-002"]["status"] == "NOT_EVALUATED"
    assert evals_by_rule["PIM-002"]["reason"] == "licence_required"
    assert evals_by_rule["CA-003"]["status"] == "NOT_EVALUATED"
    assert evals_by_rule["CA-003"]["reason"] == "licence_required"

    # HTML output renders Checks Not Evaluated section cleanly with strict CSP & zero JS
    html_out = render_html_report(report)
    assert STRICT_CSP_CONTENT in html_out
    assert "<script" not in html_out.lower()
    assert "Checks Not Evaluated (3)" in html_out
    assert "NHI-010" in html_out
    assert "telemetry_unavailable" in html_out
    assert "PIM-002" in html_out
    assert "CA-003" in html_out
    assert "licence_required" in html_out
    assert "\u2014" not in html_out and "\u2013" not in html_out

    # Markdown output renders Checks Not Evaluated table cleanly
    md_out = render_markdown_report(report)
    assert "## Checks Not Evaluated (3)" in md_out
    assert "`NHI-010`" in md_out
    assert "`telemetry_unavailable`" in md_out
    assert "`PIM-002`" in md_out
    assert "`CA-003`" in md_out
    assert "`licence_required`" in md_out
    assert "\u2014" not in md_out and "\u2013" not in md_out

    # CSV output renders NOT_EVALUATED rows without breaking CSV column layout
    csv_rows = list(csv.reader(io.StringIO(render_csv_report(report))))
    header = csv_rows[0]
    not_eval_rows = [
        dict(zip(header, row, strict=True))
        for row in csv_rows[1:]
        if row[2] == "NOT_EVALUATED"
    ]
    by_rule_csv = {r["rule_id"]: r for r in not_eval_rows}
    assert set(by_rule_csv.keys()) == {"NHI-010", "PIM-002", "CA-003"}
    assert by_rule_csv["NHI-010"]["remediation_id"] == "telemetry_unavailable"
    assert by_rule_csv["PIM-002"]["remediation_id"] == "licence_required"
    assert by_rule_csv["CA-003"]["remediation_id"] == "licence_required"
