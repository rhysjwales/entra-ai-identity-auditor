"""Tests for strict-CSP single-file HTML, inline SVG, Markdown, and JSON reports."""

import json
import re

from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.models.snapshot import TenantMetadata, TenantSnapshot
from entra_ai_audit.reporting.html_renderer import STRICT_CSP_CONTENT, render_html_report
from entra_ai_audit.reporting.json_renderer import render_json_report
from entra_ai_audit.reporting.markdown_renderer import render_markdown_report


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
    assert parsed["risk_summary"]["risk_score"] == 98
    assert len(parsed["findings"]) == 18
