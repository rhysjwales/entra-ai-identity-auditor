"""QA edge cases: invalid dates, null fields, long strings, and CSV formulas."""

from __future__ import annotations

import csv
import io
import json
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path

from typer.testing import CliRunner

from entra_ai_audit.cli import app
from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.ingest.graph_client import _extract_credentials
from entra_ai_audit.ingest.loader import SnapshotLoadError, load_snapshot, resolve_demo_fixture_dir
from entra_ai_audit.ingest.normalise import coerce_text, parse_iso_datetime
from entra_ai_audit.models.enums import CredentialType
from entra_ai_audit.reporting.csv_renderer import render_csv_report, sanitise_csv_cell
from entra_ai_audit.reporting.html_renderer import render_html_report
from entra_ai_audit.reporting.json_renderer import render_json_report
from entra_ai_audit.reporting.markdown_renderer import render_markdown_report

runner = CliRunner()
LONG_TOKEN = "A" * 240


def _copy_demo_fixture(tmp_path: Path) -> Path:
    dest = tmp_path / "tenant"
    shutil.copytree(resolve_demo_fixture_dir(), dest)
    return dest


def _assert_no_nan_age(text: str) -> None:
    assert re.search(r"\bNaN\b", text) is None
    assert "aged NaN days" not in text
    assert "NaN days" not in text


def test_parse_iso_datetime_rejects_malformed_values_without_raising() -> None:
    assert parse_iso_datetime("not-a-date") is None
    assert parse_iso_datetime("2026-13-40T00:00:00Z") is None
    assert parse_iso_datetime("NaN") is None
    assert parse_iso_datetime("") is None
    assert parse_iso_datetime(None) is None
    assert parse_iso_datetime(True) is None
    parsed = parse_iso_datetime("2026-06-15T00:00:00Z")
    assert parsed == datetime(2026, 6, 15, tzinfo=UTC)


def test_invalid_as_of_never_renders_nan_in_cli_or_exports(tmp_path: Path) -> None:
    fixture = _copy_demo_fixture(tmp_path)
    metadata_path = fixture / "tenant_metadata.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    metadata["as_of_date"] = "definitely-not-a-date"
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")

    try:
        load_snapshot(fixture)
        raise AssertionError("invalid as_of_date must fail snapshot loading")
    except SnapshotLoadError as exc:
        _assert_no_nan_age(str(exc))

    out_dir = tmp_path / "bad-as-of"
    result = runner.invoke(
        app,
        [
            "scan",
            "--input",
            str(fixture),
            "--out",
            str(out_dir),
            "--format",
            "html,md,json,csv",
        ],
    )
    assert result.exit_code == 1
    _assert_no_nan_age(result.output)
    assert not (out_dir / "report.html").exists()

    cli_as_of = runner.invoke(
        app,
        ["scan", "--demo", "--as-of", "not-a-date", "--out", str(tmp_path / "cli-as-of")],
    )
    assert cli_as_of.exit_code == 1
    _assert_no_nan_age(cli_as_of.output)
    assert "Invalid --as-of" in cli_as_of.output


def test_invalid_credential_dates_are_dropped_and_reports_never_contain_nan(
    tmp_path: Path,
) -> None:
    fixture = _copy_demo_fixture(tmp_path)
    sp_path = fixture / "service_principals.json"
    principals = json.loads(sp_path.read_text(encoding="utf-8"))
    principals[1]["credentials"][0]["start_date_time"] = "bogus-start"
    principals[1]["credentials"][0]["end_date_time"] = "bogus-end"
    principals[1]["last_sign_in_date_time"] = "not-a-signin-date"
    sp_path.write_text(json.dumps(principals), encoding="utf-8")

    snapshot = load_snapshot(fixture)
    remaining_ids = {cred.key_id for cred in snapshot.service_principals[1].credentials}
    assert "70000000-0000-4000-8000-000000000010" not in remaining_ids
    assert snapshot.service_principals[1].last_sign_in_date_time is None

    report = run_audit(snapshot)
    artefacts = (
        render_html_report(report),
        render_markdown_report(report),
        render_json_report(report),
        render_csv_report(report),
    )
    for artefact in artefacts:
        _assert_no_nan_age(artefact)
        assert "aged NaN days" not in artefact


def test_graph_credentials_skip_invalid_dates_and_null_display_names() -> None:
    creds = _extract_credentials(
        {
            "passwordCredentials": [
                {
                    "keyId": "cred-bad-dates",
                    "displayName": None,
                    "startDateTime": "nope",
                    "endDateTime": "also-nope",
                },
                {
                    "keyId": "cred-good",
                    "displayName": None,
                    "startDateTime": "2026-01-01T00:00:00Z",
                    "endDateTime": "2026-07-01T00:00:00Z",
                    "customKeyIdentifier": {"unexpected": True},
                },
            ],
            "keyCredentials": "not-a-list",
        }
    )
    assert len(creds) == 1
    assert creds[0].key_id == "cred-good"
    assert creds[0].display_name == ""
    assert creds[0].credential_type == CredentialType.SECRET
    assert creds[0].custom_key_identifier is None
    assert creds[0].age_days(datetime(2026, 6, 15, tzinfo=UTC)) >= 0


def test_null_and_wrong_type_display_names_are_coerced(tmp_path: Path) -> None:
    fixture = _copy_demo_fixture(tmp_path)
    metadata_path = fixture / "tenant_metadata.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    metadata["tenant_display_name"] = None
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")

    sp_path = fixture / "service_principals.json"
    principals = json.loads(sp_path.read_text(encoding="utf-8"))
    principals[1]["display_name"] = None
    sp_path.write_text(json.dumps(principals), encoding="utf-8")

    users_path = fixture / "users.json"
    users = json.loads(users_path.read_text(encoding="utf-8"))
    users[0]["display_name"] = 12345
    users_path.write_text(json.dumps(users), encoding="utf-8")

    snapshot = load_snapshot(fixture)
    assert snapshot.metadata.tenant_display_name == "Unknown Entra Tenant"
    assert snapshot.service_principals[1].display_name == snapshot.service_principals[1].id
    assert snapshot.users[0].display_name == "12345"

    report = run_audit(snapshot)
    html = render_html_report(report)
    markdown = render_markdown_report(report)
    json_text = render_json_report(report)
    csv_text = render_csv_report(report)
    for artefact in (html, markdown, json_text, csv_text):
        assert "Cannot read properties of null" not in artefact
        assert "AttributeError" not in artefact

    out_dir = tmp_path / "null-fields"
    result = runner.invoke(
        app,
        ["scan", "--input", str(fixture), "--out", str(out_dir), "--format", "html,json"],
    )
    assert result.exit_code == 0, result.output
    assert (out_dir / "report.html").is_file()


def test_coerce_text_never_calls_string_methods_on_null() -> None:
    assert coerce_text(None, "fallback") == "fallback"
    assert coerce_text({"nope": True}, "fallback") == "fallback"
    assert coerce_text("  Parent Automation Hub SP  ") == "Parent Automation Hub SP"


def test_html_reports_wrap_long_unbroken_finding_and_tenant_strings(
    tmp_path: Path,
) -> None:
    fixture = _copy_demo_fixture(tmp_path)
    metadata_path = fixture / "tenant_metadata.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    metadata["tenant_display_name"] = LONG_TOKEN
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")

    sp_path = fixture / "service_principals.json"
    principals = json.loads(sp_path.read_text(encoding="utf-8"))
    principals[1]["display_name"] = LONG_TOKEN
    sp_path.write_text(json.dumps(principals), encoding="utf-8")

    report = run_audit(load_snapshot(fixture))
    html = render_html_report(report)
    style_match = re.search(r"<style>(.*?)</style>", html, flags=re.DOTALL)
    assert style_match is not None
    css = style_match.group(1)

    def _rule_body(selector: str) -> str:
        match = re.search(rf"{re.escape(selector)}\s*\{{([^}}]+)\}}", css, flags=re.DOTALL)
        assert match is not None, f"Missing CSS rule for selector: {selector}"
        return match.group(1)

    for selector in (
        ".banner h1",
        ".finding-title",
        ".finding-summary",
        ".finding-meta",
        ".meta-item",
        "th, td",
    ):
        body = _rule_body(selector)
        assert re.search(r"overflow-wrap\s*:\s*anywhere", body), selector
        assert re.search(r"word-break\s*:\s*break-word", body), selector

    assert LONG_TOKEN in html
    assert report.tenant_display_name == LONG_TOKEN


def test_csv_export_prefixes_formula_cells() -> None:
    assert sanitise_csv_cell('=HYPERLINK("https://evil.example","Click")').startswith("'=")
    assert sanitise_csv_cell("+cmd").startswith("'+")
    assert sanitise_csv_cell("-2+3").startswith("'-")
    assert sanitise_csv_cell("@SUM(1+1)").startswith("'@")
    assert sanitise_csv_cell("Severn Valley Logistics Ltd") == "Severn Valley Logistics Ltd"

    report = run_audit(load_snapshot(resolve_demo_fixture_dir()))
    malicious = report.findings[0].model_copy(
        update={
            "title": '=HYPERLINK("https://evil.example","Click")',
            "subject_name": "+cmd|' /C calc'!A0",
        }
    )
    poisoned = report.model_copy(update={"findings": (malicious,)})
    rows = list(csv.reader(io.StringIO(render_csv_report(poisoned))))
    parsed = dict(zip(rows[0], rows[1], strict=True))
    assert parsed["title"].startswith("'=")
    assert parsed["subject_name"].startswith("'+")
