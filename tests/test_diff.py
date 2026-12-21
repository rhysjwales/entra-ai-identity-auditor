"""Tests for before-and-after diff engine, remediated fixture, renderers, and CLI."""

import csv
import io
import json
import re
import time
from pathlib import Path

from typer.testing import CliRunner

from entra_ai_audit.cli import app
from entra_ai_audit.engine.diff import compute_diff, format_score_delta
from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.ingest.loader import load_demo_snapshot, load_remediated_snapshot
from entra_ai_audit.models.enums import PrincipalType, RiskCategory, Severity
from entra_ai_audit.models.findings import AuditFinding, AuditReport
from entra_ai_audit.reporting.diff_renderer import (
    DIFF_CSV_COLUMNS,
    render_diff_csv,
    render_diff_html,
    render_diff_json,
    render_diff_markdown,
)
from entra_ai_audit.reporting.html_renderer import STRICT_CSP_CONTENT
from entra_ai_audit.reporting.json_renderer import write_json_report

runner = CliRunner()


def _make_finding(
    *,
    rule_id: str,
    subject_id: str,
    subject_name: str,
    severity: Severity,
    category: RiskCategory = RiskCategory.PRIVILEGE_CONSENT,
) -> AuditFinding:
    return AuditFinding(
        finding_id=f"FND-{rule_id}-{subject_id[-6:]}",
        rule_id=rule_id,
        title=f"Synthetic finding {rule_id}",
        severity=severity,
        category=category,
        subject_id=subject_id,
        subject_name=subject_name,
        subject_type=PrincipalType.SERVICE_PRINCIPAL,
        summary=f"Synthetic summary for {subject_name}.",
        remediation_id=f"REM-{rule_id.split('-')[-1]}",
        evidence={"synthetic": True},
    )


def test_demo_and_remediated_diff_computes_exact_delta() -> None:
    baseline = run_audit(load_demo_snapshot())
    current = run_audit(load_remediated_snapshot())

    diff_report = compute_diff(baseline, current)

    assert diff_report.tenant_id == baseline.tenant_id == current.tenant_id
    assert diff_report.compared_packs == ("nhi", "groups", "pim", "ca")
    assert diff_report.baseline_risk_score == 97
    assert diff_report.baseline_grade == "F"
    assert diff_report.current_risk_score == 3
    assert diff_report.current_grade == "A"
    assert diff_report.score_delta == -94
    assert diff_report.score_delta_summary == "97 (Grade F) -> 3 (Grade A), -94 pts"

    assert diff_report.baseline_total_findings == 33
    assert diff_report.current_total_findings == 3
    assert diff_report.remediated_count == 31
    assert diff_report.persistent_count == 2
    assert diff_report.new_count == 1

    new_pairs = [(f.rule_id, f.subject_id) for f in diff_report.new_findings]
    assert new_pairs == [("NHI-008", "20000000-0000-4000-8000-000000000006")]

    persistent_pairs = sorted((f.rule_id, f.subject_id) for f in diff_report.persistent_findings)
    assert persistent_pairs == [
        ("NHI-010", "40000000-0000-4000-8000-000000000003"),
        ("NHI-012", "20000000-0000-4000-8000-000000000003"),
    ]

    assert diff_report.remediated_severity_counts["CRITICAL"] == 11
    assert diff_report.remediated_severity_counts["HIGH"] == 14
    assert diff_report.new_severity_counts["MEDIUM"] == 1

    # NHI-only diff preserves exact v1 score delta (98 -> 9, -89 pts)
    nhi_diff = compute_diff(baseline, current, packs=("nhi",))
    assert nhi_diff.score_delta_summary == "98 (Grade F) -> 9 (Grade A), -89 pts"
    assert nhi_diff.remediated_count == 16


def test_compute_diff_handles_regressions_and_identical_reports() -> None:
    baseline = run_audit(load_remediated_snapshot(), packs="nhi")
    same_diff = compute_diff(baseline, baseline)
    assert same_diff.score_delta == 0
    assert same_diff.remediated_count == 0
    assert same_diff.new_count == 0
    assert same_diff.persistent_count == len(baseline.findings)
    assert same_diff.score_delta_summary == "9 (Grade A) -> 9 (Grade A), 0 pts"

    # Introduce a CRITICAL regression on top of baseline
    new_crit = _make_finding(
        rule_id="NHI-003",
        subject_id="20000000-0000-4000-8000-000000000099",
        subject_name="Unapproved Admin SP",
        severity=Severity.CRITICAL,
    )
    regressed_report = baseline.model_copy(update={"findings": (*baseline.findings, new_crit)})
    reg_diff = compute_diff(baseline, regressed_report)
    assert reg_diff.score_delta == 18
    assert reg_diff.current_risk_score == 27
    assert reg_diff.current_grade == "B"
    assert reg_diff.score_delta_summary == "9 (Grade A) -> 27 (Grade B), +18 pts"
    assert reg_diff.new_count == 1
    assert reg_diff.new_findings[0].severity == Severity.CRITICAL
    assert format_score_delta(98, "F", 24, "B") == "98 (Grade F) -> 24 (Grade B), -74 pts"


def test_diff_html_strict_csp_zero_js_and_escaping() -> None:
    baseline = run_audit(load_demo_snapshot())
    current = run_audit(load_remediated_snapshot())
    current_xss = current.model_copy(
        update={"tenant_display_name": 'Severn <script>alert("x")</script> Ltd'}
    )
    diff_report = compute_diff(baseline, current_xss)
    html = render_diff_html(diff_report)

    expected_meta = f'<meta http-equiv="Content-Security-Policy" content="{STRICT_CSP_CONTENT}">'
    assert expected_meta in html
    assert "<script" not in html.lower()
    assert "&lt;script&gt;" in html
    assert re.search(r"\son[a-z]+\s*=", html, flags=re.IGNORECASE) is None
    assert "http://" not in html.lower()
    assert "https://" not in html.lower()
    assert "\u2014" not in html
    assert "\u2013" not in html
    assert html.lower().count("<svg") == 2
    assert "97 (Grade F) -&gt; 3 (Grade A), -94 pts" in html
    assert "Newly Introduced Findings" in html
    assert "Remediated Findings" in html
    assert "Persistent Findings" in html


def test_diff_markdown_json_and_csv_renderers() -> None:
    diff_report = compute_diff(
        run_audit(load_demo_snapshot()),
        run_audit(load_remediated_snapshot()),
    )

    md = render_diff_markdown(diff_report)
    assert "97 (Grade F) -> 3 (Grade A), -94 pts" in md
    assert "Newly Introduced Findings (1)" in md
    assert "Remediated Findings (31)" in md
    assert "Persistent Findings (2)" in md
    assert "\u2014" not in md and "\u2013" not in md

    parsed = json.loads(render_diff_json(diff_report))
    assert parsed["score_delta"] == -94
    assert parsed["remediated_count"] == 31
    assert parsed["new_count"] == 1
    assert parsed["persistent_count"] == 2

    csv_text = render_diff_csv(diff_report)
    rows = list(csv.reader(io.StringIO(csv_text)))
    assert tuple(rows[0]) == DIFF_CSV_COLUMNS
    assert len(rows) - 1 == 31 + 1 + 2
    statuses = [r[0] for r in rows[1:]]
    assert statuses.count("NEW") == 1
    assert statuses.count("REMEDIATED") == 31
    assert statuses.count("PERSISTENT") == 2


def test_cli_diff_demo_succeeds_fast_and_writes_outputs(tmp_path: Path) -> None:
    out_dir = tmp_path / "diff-demo-out"
    start = time.perf_counter()
    result = runner.invoke(
        app,
        ["diff", "--demo", "--out", str(out_dir), "--format", "html,md,json,csv"],
    )
    elapsed = time.perf_counter() - start

    assert result.exit_code == 0, result.output
    assert elapsed < 5.0
    assert (out_dir / "diff.html").is_file()
    assert (out_dir / "diff.md").is_file()
    assert (out_dir / "diff.json").is_file()
    assert (out_dir / "diff.csv").is_file()
    assert "97 (Grade F) -> 3 (Grade A), -94 pts" in result.output

    payload = json.loads((out_dir / "diff.json").read_text(encoding="utf-8"))
    assert payload["remediated_count"] == 31
    assert payload["new_count"] == 1
    assert payload["persistent_count"] == 2


def test_cli_diff_baseline_current_and_fail_on_new(tmp_path: Path) -> None:
    baseline_report = run_audit(load_demo_snapshot())
    current_report = run_audit(load_remediated_snapshot())

    base_file = write_json_report(baseline_report, tmp_path / "base" / "findings.json")
    cur_file = write_json_report(current_report, tmp_path / "cur" / "findings.json")

    # High threshold passes (only 1 new MEDIUM finding)
    res_pass = runner.invoke(
        app,
        [
            "diff",
            "--baseline",
            str(base_file),
            "--current",
            str(cur_file),
            "--out",
            str(tmp_path / "out-pass"),
            "--fail-on-new",
            "high",
        ],
    )
    assert res_pass.exit_code == 0, res_pass.output

    # Medium threshold fails with exit code 2
    res_fail_med = runner.invoke(
        app,
        [
            "diff",
            "--baseline",
            str(base_file),
            "--current",
            str(cur_file),
            "--out",
            str(tmp_path / "out-fail-med"),
            "--fail-on-new",
            "medium",
        ],
    )
    assert res_fail_med.exit_code == 2

    # Critical regression triggers --fail-on-new critical
    crit_finding = _make_finding(
        rule_id="NHI-003",
        subject_id="20000000-0000-4000-8000-000000000088",
        subject_name="Critical Regression SP",
        severity=Severity.CRITICAL,
    )
    regressed: AuditReport = current_report.model_copy(
        update={"findings": (*current_report.findings, crit_finding)}
    )
    reg_file = write_json_report(regressed, tmp_path / "reg" / "findings.json")

    res_fail_crit = runner.invoke(
        app,
        [
            "diff",
            "--baseline",
            str(base_file),
            "--current",
            str(reg_file),
            "--out",
            str(tmp_path / "out-fail-crit"),
            "--fail-on-new",
            "critical",
        ],
    )
    assert res_fail_crit.exit_code == 2


def test_cli_diff_handles_invalid_and_missing_inputs_without_traceback(tmp_path: Path) -> None:
    valid_report = run_audit(load_demo_snapshot())
    valid_file = write_json_report(valid_report, tmp_path / "valid.json")

    # Missing baseline file
    res_missing = runner.invoke(
        app,
        [
            "diff",
            "--baseline",
            str(tmp_path / "missing.json"),
            "--current",
            str(valid_file),
            "--out",
            str(tmp_path / "o1"),
        ],
    )
    assert res_missing.exit_code == 1
    assert "Traceback" not in res_missing.output

    # Malformed JSON
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid", encoding="utf-8")
    res_bad = runner.invoke(
        app,
        [
            "diff",
            "--baseline",
            str(valid_file),
            "--current",
            str(bad_json),
            "--out",
            str(tmp_path / "o2"),
        ],
    )
    assert res_bad.exit_code == 1
    assert "Traceback" not in res_bad.output

    # Valid JSON but wrong schema
    wrong_schema = tmp_path / "wrong.json"
    wrong_schema.write_text('{"hello": "world"}', encoding="utf-8")
    res_schema = runner.invoke(
        app,
        [
            "diff",
            "--baseline",
            str(wrong_schema),
            "--current",
            str(valid_file),
            "--out",
            str(tmp_path / "o3"),
        ],
    )
    assert res_schema.exit_code == 1
    assert "Traceback" not in res_schema.output

    # Missing required flags
    res_no_args = runner.invoke(app, ["diff", "--out", str(tmp_path / "o4")])
    assert res_no_args.exit_code == 1

    # Combining --demo with --baseline
    res_conflict = runner.invoke(
        app,
        ["diff", "--demo", "--baseline", str(valid_file), "--out", str(tmp_path / "o5")],
    )
    assert res_conflict.exit_code == 1

    # Top-level --demo combined with diff subcommand is rejected cleanly
    res_top_conflict = runner.invoke(app, ["--demo", "diff"])
    assert res_top_conflict.exit_code == 1


def test_diff_csv_neutralises_formula_injection_and_markdown_escapes_table_pipes() -> None:
    baseline = run_audit(load_remediated_snapshot())
    tricky_finding = _make_finding(
        rule_id="NHI-003",
        subject_id="20000000-0000-4000-8000-000000000097",
        subject_name="=cmd|' /C calc'|App\nSecondLine",
        severity=Severity.CRITICAL,
    )
    current = baseline.model_copy(update={"findings": (*baseline.findings, tricky_finding)})
    diff_report = compute_diff(baseline, current)

    # CSV formula injection must be neutralised with leading single quote
    csv_rows = list(csv.reader(io.StringIO(render_diff_csv(diff_report))))
    new_row = next(dict(zip(csv_rows[0], r, strict=True)) for r in csv_rows[1:] if r[0] == "NEW")
    assert new_row["subject_name"].startswith("'=")

    # Markdown table pipes and newlines must be escaped so row column count stays intact
    md = render_diff_markdown(diff_report)
    new_section = md.split("## Newly Introduced Findings")[1].split("## Remediated Findings")[0]
    assert "=cmd\\|' /C calc'\\|App SecondLine" in new_section
    assert "\nSecondLine" not in new_section
