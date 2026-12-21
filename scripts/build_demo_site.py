"""Build the static, zero-upload GitHub Pages demo showcase site.

Runs the real ``entra_ai_audit`` Python engine, diff engine, remediation
generator, and Helpdesk Reset Guard against the bundled synthetic
``Severn Valley Logistics Ltd`` fixtures and writes a static, strict-CSP,
zero-JavaScript site into ``--out`` (default: ``site/``).
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from entra_ai_audit.engine.diff import DiffReport, compute_diff
from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.ingest.loader import load_demo_snapshot, load_remediated_snapshot
from entra_ai_audit.mappings import (
    CYBER_ESSENTIALS_CITATION,
    CYBER_ESSENTIALS_CLOUD_NOTE,
    CYBER_ESSENTIALS_FRAMEWORK_NAME,
    NIST_CITATION,
    NIST_NCCOE_CAPABILITY_AREAS,
    NIST_NOTE,
    OWASP_AGENTIC_2026_CONTROLS,
    OWASP_CITATION,
    OWASP_FRAMEWORK_NAME,
    RULE_CONTROL_MAPPINGS,
    STANDARDS_NOTE,
    UK_CYBER_ESSENTIALS_CONTROLS,
)
from entra_ai_audit.models.enums import ResetTier, Severity, VerificationMethod, VerificationOutcome
from entra_ai_audit.models.findings import AuditReport
from entra_ai_audit.remediation.generator import generate_remediations
from entra_ai_audit.reporting.csv_renderer import write_csv_report
from entra_ai_audit.reporting.diff_renderer import write_diff_html, write_diff_markdown
from entra_ai_audit.reporting.html_renderer import (
    STRICT_CSP_CONTENT,
    TEMPLATES_DIR,
    write_html_report,
)
from entra_ai_audit.reporting.json_renderer import write_json_report
from entra_ai_audit.reporting.markdown_renderer import write_markdown_report
from entra_ai_audit.reset_guard.ledger import append_verification_record, init_ledger
from entra_ai_audit.reset_guard.policy import default_reset_policy, evaluate_reset_policy
from entra_ai_audit.reset_guard.verifier import LedgerVerificationResult, verify_ledger

FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<rect width="32" height="32" rx="7" fill="#060b16"/>'
    '<path d="M16 4L26 8.5V16.2C26 21.8 21.7 26.2 16 28C10.3 26.2 6 21.8 6 16.2V8.5L16 4Z" '
    'fill="#0f2540" stroke="#38bdf8" stroke-width="1.8"/>'
    '<circle cx="16" cy="12" r="2.2" fill="#34d399"/>'
    '<circle cx="11.5" cy="19.2" r="1.9" fill="#38bdf8"/>'
    '<circle cx="20.5" cy="19.2" r="1.9" fill="#38bdf8"/>'
    '<path d="M16 14.2L12.6 17.7M16 14.2L19.4 17.7M13.4 19.2H18.6" '
    'stroke="#93c5fd" stroke-width="1.4" stroke-linecap="round"/>'
    "</svg>"
)
FAVICON_DATA_URI = f"data:image/svg+xml,{quote(FAVICON_SVG, safe='')}"

_DEMO_HUB_CSS = """
    .demo-hub-nav {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px 16px;
      margin-bottom: 14px;
      padding: 10px 14px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      font-size: 0.84rem;
      max-width: 100%;
    }

    .demo-hub-nav a {
      color: var(--accent);
      font-weight: 700;
      text-decoration: none;
    }

    .demo-hub-nav a:hover {
      text-decoration: underline;
    }

    .demo-hub-links {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px 14px;
      min-width: 0;
    }

    .demo-hub-pill {
      font-size: 0.74rem;
      font-weight: 600;
      color: var(--muted);
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 2px 10px;
      max-width: 100%;
      overflow-wrap: anywhere;
    }

    .demo-hub-footer-links {
      margin-top: 6px;
      display: flex;
      flex-wrap: wrap;
      justify-content: center;
      gap: 8px 14px;
    }

    .demo-hub-footer-links a {
      color: var(--accent);
      text-decoration: none;
      font-weight: 600;
    }

    .demo-hub-footer-links a:hover {
      text-decoration: underline;
    }

    @media print {
      .demo-hub-nav { display: none; }
    }
"""


@dataclass(frozen=True)
class ArtefactEntry:
    """Metadata for a downloadable sample artefact displayed on index.html."""

    filename: str
    format_label: str
    description: str
    size_label: str


@dataclass(frozen=True)
class DemoSiteBuildResult:
    """Summary of generated demo site files and verified live engine outputs."""

    out_dir: Path
    files: tuple[Path, ...]
    report: AuditReport
    diff: DiffReport
    rem001_filename: str
    ledger_verification: LedgerVerificationResult


def pluralise(count: int, singular: str, plural: str | None = None) -> str:
    """Return a grammatically pluralised count label in British English."""
    form = singular if abs(count) == 1 else (plural if plural is not None else f"{singular}s")
    return f"{count} {form}"


def _format_file_size(path: Path) -> str:
    size_bytes = path.stat().st_size
    if size_bytes < 1024:
        return f"{size_bytes} B"
    return f"{size_bytes / 1024:.1f} KB"


def _inject_demo_hub_chrome(html_text: str, *, active_page: str) -> str:
    """Inject a subtle Back to Demo Hub bar, inline favicon and footer links into site copies."""
    if STRICT_CSP_CONTENT not in html_text:
        raise ValueError(f"Missing strict CSP meta content in generated {active_page}.")

    favicon_tag = f'  <link rel="icon" type="image/svg+xml" href="{FAVICON_DATA_URI}">\n  <style>'
    if "  <style>" not in html_text:
        raise ValueError(f"Expected <style> block in generated {active_page}.")
    updated = html_text.replace("  <style>", favicon_tag, 1)

    if "  </style>" not in updated:
        raise ValueError(f"Expected </style> closing tag in generated {active_page}.")
    updated = updated.replace("  </style>", f"{_DEMO_HUB_CSS}  </style>", 1)

    if active_page == "report.html":
        sibling_link = '<a href="./diff.html">View Before-and-After Diff &rarr;</a>'
    else:
        sibling_link = '<a href="./report.html">View Executive Audit Report &rarr;</a>'

    nav_markup = (
        '  <div class="container">\n'
        '    <nav class="demo-hub-nav" aria-label="Demo Hub Navigation">\n'
        '      <div class="demo-hub-links">\n'
        '        <a href="./index.html">&larr; Back to Demo Hub</a>\n'
        f"        {sibling_link}\n"
        "      </div>\n"
        '      <span class="demo-hub-pill">Synthetic Demo: Severn Valley Logistics Ltd</span>\n'
        "    </nav>"
    )
    container_marker = '  <div class="container">'
    if container_marker not in updated:
        raise ValueError(f"Expected container wrapper in generated {active_page}.")
    updated = updated.replace(container_marker, nav_markup, 1)

    footer_links = (
        '      <div class="demo-hub-footer-links">\n'
        '        <a href="./index.html">Demo Hub</a>\n'
        '        <a href="https://github.com/rhysjwales/entra-ai-identity-auditor" '
        'rel="noopener noreferrer">GitHub Repo</a>\n'
        '        <a href="https://github.com/rhysjwales" rel="noopener noreferrer">'
        "github.com/rhysjwales</a>\n"
        '        <a href="https://rhysj.wales" rel="noopener noreferrer">rhysj.wales</a>\n'
        "      </div>\n"
        "    </footer>"
    )
    if "    </footer>" not in updated:
        raise ValueError(f"Expected </footer> tag in generated {active_page}.")
    updated = updated.replace("    </footer>", footer_links, 1)

    return updated


def _build_reset_guard_demo_preview() -> tuple[str, list[dict[str, Any]], LedgerVerificationResult]:
    """Generate and verify a real SHA-256 hash-chained reset-audit.jsonl sample ledger."""
    with tempfile.TemporaryDirectory(prefix="entra-reset-guard-demo-") as tmp:
        ledger_path = Path(tmp) / "reset-audit.jsonl"
        policy = default_reset_policy()

        init_ledger(
            ledger_path,
            policy=policy,
            timestamp_utc=datetime(2026, 6, 15, 9, 0, 0, tzinfo=UTC),
        )

        # 1. Approved privileged reset with Entra Verified ID + peer-admin callback + FIDO2
        approved_checks = (
            VerificationMethod.ENTRA_VERIFIED_ID,
            VerificationMethod.PEER_ADMIN_CALLBACK,
            VerificationMethod.FIDO2_STEP_UP,
        )
        approved_eval = evaluate_reset_policy(
            policy,
            ResetTier.PRIVILEGED,
            checks_completed=approved_checks,
            directory_contact_confirmed=True,
        )
        if approved_eval.outcome != VerificationOutcome.APPROVED:
            raise RuntimeError("Expected privileged reset preview to evaluate as APPROVED.")

        append_verification_record(
            ledger_path,
            ticket_id="INC-2026-0412",
            operator_id="helpdesk.op01",
            target_user_id="10000000-0000-4000-8000-000000000001",
            target_upn="admin.ops@severnvalleylogistics.example",
            policy_tier=ResetTier.PRIVILEGED,
            checks_required=approved_eval.checks_required,
            checks_completed=approved_eval.checks_completed,
            directory_contact_confirmed=True,
            verified_id_presentation_ref="vid-pres-9f3a2c11",
            manager_callback_ref="cb-secadmin-20260615-0912",
            step_up_ref="fido2-assert-7741",
            outcome=approved_eval.outcome,
            denial_reason=approved_eval.denial_reason,
            timestamp_utc=datetime(2026, 6, 15, 9, 12, 0, tzinfo=UTC),
        )

        # 2. Denied privileged reset attempt (unapproved SMS step-up, missing directory check)
        denied_eval = evaluate_reset_policy(
            policy,
            ResetTier.PRIVILEGED,
            checks_completed=(),
            directory_contact_confirmed=False,
            rejected_step_up_method="sms",
        )
        if denied_eval.outcome != VerificationOutcome.DENIED:
            raise RuntimeError("Expected weak privileged reset preview to evaluate as DENIED.")

        append_verification_record(
            ledger_path,
            ticket_id="INC-2026-0419",
            operator_id="helpdesk.op02",
            target_user_id="10000000-0000-4000-8000-000000000002",
            target_upn="admin.security@severnvalleylogistics.example",
            policy_tier=ResetTier.PRIVILEGED,
            checks_required=denied_eval.checks_required,
            checks_completed=denied_eval.checks_completed,
            directory_contact_confirmed=False,
            verified_id_presentation_ref=None,
            manager_callback_ref=None,
            step_up_ref=None,
            outcome=denied_eval.outcome,
            denial_reason=denied_eval.denial_reason,
            timestamp_utc=datetime(2026, 6, 15, 9, 24, 0, tzinfo=UTC),
        )

        verification = verify_ledger(ledger_path)
        if not verification.is_valid or verification.records_checked != 3:
            raise RuntimeError(
                f"Generated reset-guard preview ledger failed verification: {verification.issues}"
            )

        raw_jsonl = ledger_path.read_text(encoding="utf-8").strip()
        parsed_records = [json.loads(line) for line in raw_jsonl.splitlines() if line.strip()]
        return raw_jsonl, parsed_records, verification


def _build_governance_context() -> dict[str, Any]:
    """Read live governance framework mappings directly from entra_ai_audit.mappings."""
    mapped_owasp_codes: set[str] = set()
    mapped_ce_controls: set[str] = set()
    for mappings in RULE_CONTROL_MAPPINGS.values():
        for mapping in mappings:
            if mapping.framework == OWASP_FRAMEWORK_NAME:
                mapped_owasp_codes.add(mapping.control_id)
            elif mapping.framework == CYBER_ESSENTIALS_FRAMEWORK_NAME:
                mapped_ce_controls.add(mapping.control_name)

    owasp_items = [
        {"code": code, "name": name, "is_mapped": code in mapped_owasp_codes}
        for code, name in OWASP_AGENTIC_2026_CONTROLS.items()
    ]
    ce_controls = [
        {"name": ctrl, "is_mapped": ctrl in mapped_ce_controls}
        for ctrl in UK_CYBER_ESSENTIALS_CONTROLS
    ]

    return {
        "rule_count": len(RULE_CONTROL_MAPPINGS),
        "owasp_citation": OWASP_CITATION,
        "owasp_items": owasp_items,
        "nist_citation": NIST_CITATION,
        "nist_note": NIST_NOTE,
        "nist_areas": NIST_NCCOE_CAPABILITY_AREAS,
        "ce_citation": CYBER_ESSENTIALS_CITATION,
        "ce_cloud_note": CYBER_ESSENTIALS_CLOUD_NOTE,
        "ce_controls": ce_controls,
        "standards_note": STANDARDS_NOTE,
    }


def build_demo_site(out_dir: Path) -> DemoSiteBuildResult:
    """Build the complete static GitHub Pages demo showcase site in ``out_dir``."""
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Run real offline audit against bundled synthetic Severn Valley Logistics Ltd demo
    demo_snapshot = load_demo_snapshot()
    demo_report = run_audit(demo_snapshot)

    report_html_path = write_html_report(demo_report, out_dir / "report.html")
    report_md_path = write_markdown_report(demo_report, out_dir / "report.md")
    findings_json_path = write_json_report(demo_report, out_dir / "findings.json")
    findings_csv_path = write_csv_report(demo_report, out_dir / "findings.csv")

    # 2. Run real before-and-after remediation diff against bundled remediated fixture
    remediated_snapshot = load_remediated_snapshot()
    remediated_report = run_audit(remediated_snapshot)
    diff_report = compute_diff(demo_report, remediated_report)

    diff_html_path = write_diff_html(diff_report, out_dir / "diff.html")
    diff_md_path = write_diff_markdown(diff_report, out_dir / "diff.md")

    # 3. Inject subtle Back to Demo Hub nav + inline favicon into site copies only
    report_html_path.write_text(
        _inject_demo_hub_chrome(
            report_html_path.read_text(encoding="utf-8"),
            active_page="report.html",
        ),
        encoding="utf-8",
    )
    diff_html_path.write_text(
        _inject_demo_hub_chrome(
            diff_html_path.read_text(encoding="utf-8"),
            active_page="diff.html",
        ),
        encoding="utf-8",
    )

    # 4. Generate real REM-001 -WhatIf PowerShell remediation preview from findings.json
    with tempfile.TemporaryDirectory(prefix="entra-rem001-preview-") as tmp_rem:
        rem_result = generate_remediations(
            findings_json_path,
            Path(tmp_rem),
            dry_run=True,
            rule_filter="NHI-001",
        )
        if not rem_result.scripts:
            raise RuntimeError("Expected at least one REM-001 script from demo findings.json.")
        first_rem = rem_result.scripts[0]
        rem001_filename = first_rem.filename
        rem001_finding = first_rem.finding
        rem001_script = first_rem.path.read_text(encoding="utf-8").rstrip()

    # 5. Generate and verify real SHA-256 hash-chained reset-audit.jsonl preview
    ledger_jsonl, ledger_records, ledger_verification = _build_reset_guard_demo_preview()

    # 6. Collect downloadable sample artefact metadata
    artefacts = (
        ArtefactEntry(
            filename="findings.csv",
            format_label="CSV",
            description="Spreadsheet and SIEM-ready table of all findings and framework mappings",
            size_label=_format_file_size(findings_csv_path),
        ),
        ArtefactEntry(
            filename="report.md",
            format_label="Markdown",
            description="Executive audit summary with embedded Mermaid attack-path diagram",
            size_label=_format_file_size(report_md_path),
        ),
        ArtefactEntry(
            filename="findings.json",
            format_label="JSON",
            description="Canonical machine-readable report and structured finding evidence",
            size_label=_format_file_size(findings_json_path),
        ),
        ArtefactEntry(
            filename="diff.md",
            format_label="Markdown",
            description="Before-and-after remediation posture delta summary for PRs and CABs",
            size_label=_format_file_size(diff_md_path),
        ),
    )

    # 7. Render site/index.html using Jinja2 with strict autoescaping
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["pluralise"] = pluralise
    template = env.get_template("demo_site.html.j2")
    attack_path_count = sum(
        1
        for finding in demo_report.findings
        if finding.rule_id == "NHI-001" and finding.attack_path
    )
    new_high_critical_count = sum(
        1
        for finding in diff_report.new_findings
        if finding.severity in (Severity.CRITICAL, Severity.HIGH)
    )

    index_html = template.render(
        csp_content=STRICT_CSP_CONTENT,
        favicon_data_uri=FAVICON_DATA_URI,
        report=demo_report,
        diff=diff_report,
        as_of_iso=demo_report.as_of_date.strftime("%Y-%m-%dT%H:%M:%SZ"),
        attack_path_count=attack_path_count,
        new_high_critical_count=new_high_critical_count,
        artefacts=artefacts,
        rem001_filename=rem001_filename,
        rem001_finding=rem001_finding,
        rem001_script=rem001_script,
        ledger_jsonl=ledger_jsonl,
        ledger_records=ledger_records,
        ledger_verification=ledger_verification,
        **_build_governance_context(),
    )

    index_html_path = out_dir / "index.html"
    index_html_path.write_text(index_html, encoding="utf-8")

    generated_files = (
        index_html_path,
        report_html_path,
        diff_html_path,
        findings_json_path,
        findings_csv_path,
        report_md_path,
        diff_md_path,
    )
    return DemoSiteBuildResult(
        out_dir=out_dir,
        files=generated_files,
        report=demo_report,
        diff=diff_report,
        rem001_filename=rem001_filename,
        ledger_verification=ledger_verification,
    )


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build the static, zero-upload GitHub Pages demo showcase site."
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("site"),
        help="Output directory for generated static site files (default: site).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for generating the static demo showcase site."""
    args = _parse_args(argv)
    result = build_demo_site(args.out)
    print(f"Built static demo showcase site in: {result.out_dir.resolve()}")
    print(
        f"Demo report : {result.report.risk_summary.risk_score}/100 "
        f"(Grade {result.report.risk_summary.grade}), "
        f"{pluralise(result.report.risk_summary.total_findings, 'finding')}"
    )
    print(f"Diff delta  : {result.diff.score_delta_summary}")
    print(f"REM-001     : {result.rem001_filename}")
    print(
        f"Reset guard : VALID "
        f"({pluralise(result.ledger_verification.records_checked, 'record')} checked, "
        f"head={result.ledger_verification.latest_hash})"
    )
    print("Files written:")
    for path in result.files:
        print(f"  - {path.name} ({_format_file_size(path)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
