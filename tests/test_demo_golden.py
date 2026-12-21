"""Golden demo fixture regression tests and CLI exit-code contract tests."""

import json
import time
from pathlib import Path

from typer.testing import CliRunner

from entra_ai_audit.cli import app
from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.ingest.loader import resolve_demo_fixture_dir
from entra_ai_audit.models.snapshot import TenantSnapshot

runner = CliRunner()


def test_demo_tenant_matches_golden_expected_findings_manifest(
    demo_snapshot: TenantSnapshot,
) -> None:
    manifest_path = resolve_demo_fixture_dir() / "expected_findings.json"
    expected = json.loads(manifest_path.read_text(encoding="utf-8"))

    report = run_audit(demo_snapshot)

    assert report.tenant_id == expected["tenant_id"]
    assert report.as_of_date.strftime("%Y-%m-%dT%H:%M:%SZ") == expected["as_of_date"]
    assert report.risk_summary.risk_score == expected["expected_risk_score"]
    assert report.risk_summary.grade == expected["expected_grade"]
    assert report.risk_summary.total_findings == expected["expected_total_findings"]
    assert report.risk_summary.severity_counts == expected["severity_counts"]

    actual_cat_scores = {
        c.category.value: c.capped_score for c in report.risk_summary.category_scores
    }
    assert actual_cat_scores == expected["category_scores"]
    assert report.risk_summary.v1_nhi_score == expected["expected_v1_nhi_score"]
    actual_pack_scores = {ps.pack_id: ps.score for ps in report.risk_summary.pack_scores}
    assert actual_pack_scores == expected["pack_scores"]

    # NHI-only mode preserves exact v1 score (98) and 18 NHI findings
    nhi_report = run_audit(demo_snapshot, packs="nhi")
    assert nhi_report.risk_summary.risk_score == expected["expected_v1_nhi_score"]
    assert nhi_report.risk_summary.total_findings == 18

    actual_pairs = sorted([f.rule_id, f.subject_id] for f in report.findings)
    expected_pairs = sorted(expected["expected_rule_subject_pairs"])
    assert actual_pairs == expected_pairs

    triggered_subjects = {f.subject_id for f in report.findings}
    for clean_control_id in expected["zero_finding_controls"]:
        assert clean_control_id not in triggered_subjects


def test_cli_demo_succeeds_fast_and_writes_all_reports(tmp_path: Path) -> None:
    out_dir = tmp_path / "demo-out"
    start = time.perf_counter()
    result = runner.invoke(app, ["--demo", "--out", str(out_dir)])
    elapsed = time.perf_counter() - start

    assert result.exit_code == 0, result.output
    assert elapsed < 5.0
    assert (out_dir / "report.html").is_file()
    assert (out_dir / "report.md").is_file()
    assert (out_dir / "findings.json").is_file()

    findings_payload = json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))
    assert findings_payload["risk_summary"]["risk_score"] == 97
    assert findings_payload["risk_summary"]["v1_nhi_score"] == 98
    assert findings_payload["risk_summary"]["grade"] == "F"
    assert len(findings_payload["findings"]) == 33


def test_cli_demo_fail_on_breach_exits_2(tmp_path: Path) -> None:
    out_dir = tmp_path / "demo-fail"
    result = runner.invoke(app, ["--demo", "--out", str(out_dir), "--fail-on", "critical"])
    assert result.exit_code == 2
    assert (out_dir / "findings.json").is_file()


def test_cli_scan_directory_and_fail_on_exit_codes(tmp_path: Path) -> None:
    fixture_dir = resolve_demo_fixture_dir()
    out_ok = tmp_path / "scan-ok"
    res_ok = runner.invoke(
        app,
        ["scan", "--input", str(fixture_dir), "--out", str(out_ok), "--format", "html,md,json"],
    )
    assert res_ok.exit_code == 0, res_ok.output
    assert (out_ok / "report.html").is_file()
    assert (out_ok / "report.md").is_file()
    assert (out_ok / "findings.json").is_file()

    out_breach = tmp_path / "scan-breach"
    res_breach = runner.invoke(
        app,
        [
            "scan",
            "--input",
            str(fixture_dir),
            "--out",
            str(out_breach),
            "--fail-on",
            "high",
        ],
    )
    assert res_breach.exit_code == 2


def test_cli_scan_single_json_snapshot_file(
    tmp_path: Path,
    demo_snapshot: TenantSnapshot,
) -> None:
    single_file = tmp_path / "snapshot.json"
    single_file.write_text(demo_snapshot.model_dump_json(indent=2), encoding="utf-8")
    out_dir = tmp_path / "single-out"

    result = runner.invoke(
        app,
        ["scan", "--input", str(single_file), "--out", str(out_dir), "--format", "json"],
    )
    assert result.exit_code == 0, result.output
    assert (out_dir / "findings.json").is_file()
    assert not (out_dir / "report.html").exists()


def test_cli_scan_error_exit_code_1_on_missing_and_malformed_inputs(tmp_path: Path) -> None:
    # Missing input path
    res_missing = runner.invoke(
        app,
        ["scan", "--input", str(tmp_path / "does-not-exist"), "--out", str(tmp_path / "o1")],
    )
    assert res_missing.exit_code == 1

    # Malformed JSON
    bad_json = tmp_path / "malformed.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    res_bad = runner.invoke(
        app,
        ["scan", "--input", str(bad_json), "--out", str(tmp_path / "o2")],
    )
    assert res_bad.exit_code == 1

    # Invalid --format flag
    res_fmt = runner.invoke(
        app,
        ["--demo", "--out", str(tmp_path / "o3"), "--format", "xml"],
    )
    assert res_fmt.exit_code == 1
