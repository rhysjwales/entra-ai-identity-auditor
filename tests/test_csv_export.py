"""Tests for deterministic UTF-8 CSV findings export across CLI modes."""

import csv
import io
from pathlib import Path

import pytest
from typer.testing import CliRunner

from entra_ai_audit.cli import app
from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.ingest.loader import resolve_demo_fixture_dir
from entra_ai_audit.models.enums import PrincipalType, RiskCategory, Severity
from entra_ai_audit.models.findings import AuditFinding
from entra_ai_audit.models.snapshot import TenantMetadata, TenantSnapshot
from entra_ai_audit.reporting.csv_renderer import (
    CSV_COLUMNS,
    render_csv_report,
    sanitise_csv_cell,
)

runner = CliRunner()

EXPECTED_COLUMNS = (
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


def test_csv_renderer_columns_row_count_and_determinism(demo_snapshot: TenantSnapshot) -> None:
    report = run_audit(demo_snapshot)
    csv_text_1 = render_csv_report(report)
    csv_text_2 = render_csv_report(report)

    assert csv_text_1 == csv_text_2

    rows = list(csv.reader(io.StringIO(csv_text_1)))
    assert tuple(rows[0]) == EXPECTED_COLUMNS
    assert CSV_COLUMNS == EXPECTED_COLUMNS
    assert len(rows) - 1 == len(report.findings) == 33

    # Check row content aligns with report findings and verified governance mappings
    first_row = dict(zip(rows[0], rows[1], strict=True))
    assert first_row["finding_id"] == report.findings[0].finding_id
    assert first_row["severity"] == "CRITICAL"
    nhi001_row = next(
        dict(zip(rows[0], r, strict=True)) for r in rows[1:] if r[1] == "NHI-001"
    )
    assert "ASI03: Identity and Privilege Abuse" in nhi001_row["owasp_agentic"]
    assert "Scoped Authorization & Delegation" in nhi001_row["nist_nccoe"]
    assert "User access control" in nhi001_row["cyber_essentials"]
    assert nhi001_row["remediation_id"] == "REM-001"


def test_csv_renderer_handles_quoting_special_characters(base_metadata: TenantMetadata) -> None:
    clean_report = run_audit(TenantSnapshot(metadata=base_metadata))
    tricky_finding = AuditFinding(
        finding_id="FND-NHI-003-quoted",
        rule_id="NHI-003",
        title='Direct Role, "Quoted" Permission',
        severity=Severity.CRITICAL,
        category=RiskCategory.PRIVILEGE_CONSENT,
        subject_id="20000000-0000-4000-8000-000000000077",
        subject_name='Logistics, "UK" Connector\nPrimary',
        subject_type=PrincipalType.SERVICE_PRINCIPAL,
        summary="Test quoting.",
        remediation_id="REM-003",
    )
    report = clean_report.model_copy(update={"findings": (tricky_finding,)})

    csv_text = render_csv_report(report)
    rows = list(csv.reader(io.StringIO(csv_text)))
    assert len(rows) == 2
    parsed = dict(zip(rows[0], rows[1], strict=True))
    assert parsed["title"] == 'Direct Role, "Quoted" Permission'
    assert parsed["subject_name"] == 'Logistics, "UK" Connector\nPrimary'


def test_csv_renderer_clean_tenant_has_header_only(base_metadata: TenantMetadata) -> None:
    report = run_audit(TenantSnapshot(metadata=base_metadata))
    rows = list(csv.reader(io.StringIO(render_csv_report(report))))
    assert tuple(rows[0]) == EXPECTED_COLUMNS
    assert len(rows) == 1


def test_cli_demo_and_scan_support_csv_format(tmp_path: Path) -> None:
    demo_out = tmp_path / "demo-csv"
    res_demo = runner.invoke(
        app,
        ["--demo", "--out", str(demo_out), "--format", "html,md,json,csv"],
    )
    assert res_demo.exit_code == 0, res_demo.output
    csv_path = demo_out / "findings.csv"
    assert csv_path.is_file()
    rows = list(csv.reader(csv_path.read_text(encoding="utf-8").splitlines()))
    assert tuple(rows[0]) == EXPECTED_COLUMNS
    assert len(rows) - 1 == 33

    scan_out = tmp_path / "scan-csv"
    res_scan = runner.invoke(
        app,
        [
            "scan",
            "--input",
            str(resolve_demo_fixture_dir()),
            "--out",
            str(scan_out),
            "--format",
            "csv",
        ],
    )
    assert res_scan.exit_code == 0, res_scan.output
    assert (scan_out / "findings.csv").is_file()
    assert not (scan_out / "report.html").exists()


def test_cli_graph_scan_supports_csv_format(
    tmp_path: Path,
    demo_snapshot: TenantSnapshot,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import entra_ai_audit.ingest.graph_client as graph_mod

    class _FakeGraphClient:
        def __init__(self, **_kwargs: object) -> None:
            self.warnings: list[str] = []

        def __enter__(self) -> "_FakeGraphClient":
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def collect_snapshot(self, **_kwargs: object) -> TenantSnapshot:
            return demo_snapshot

    monkeypatch.setattr(
        graph_mod,
        "acquire_access_token",
        lambda **_kwargs: ("fake-token", ["Directory.Read.All"], []),
    )
    monkeypatch.setattr(graph_mod, "ReadOnlyGraphClient", _FakeGraphClient)

    graph_out = tmp_path / "graph-csv"
    res = runner.invoke(
        app,
        [
            "scan",
            "--graph",
            "--tenant-id",
            demo_snapshot.metadata.tenant_id,
            "--out",
            str(graph_out),
            "--format",
            "html,md,json,csv",
        ],
    )
    assert res.exit_code == 0, res.output
    assert (graph_out / "findings.csv").is_file()
    rows = list(csv.reader((graph_out / "findings.csv").read_text(encoding="utf-8").splitlines()))
    assert tuple(rows[0]) == EXPECTED_COLUMNS
    assert len(rows) - 1 == 33


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ('=HYPERLINK("https://evil.example","Click")', '\'=HYPERLINK("https://evil.example","Click")'),
        ("  =1+1", "'  =1+1"),
        ("+cmd|' /C calc'!A0", "'+cmd|' /C calc'!A0"),
        ("-2+3+cmd|' /C calc'!A0", "'-2+3+cmd|' /C calc'!A0"),
        ("@SUM(1+1)*cmd|' /C calc'!A0", "'@SUM(1+1)*cmd|' /C calc'!A0"),
        ("\t=1+1", "'\t=1+1"),
        ("\r=1+1", "'\r=1+1"),
        ("Severn Valley Logistics Ltd", "Severn Valley Logistics Ltd"),
        (98, "98"),
        (-89, "-89"),
        (0.5, "0.5"),
    ],
)
def test_sanitise_csv_cell_neutralises_formulas_and_preserves_numbers(
    raw: object,
    expected: str,
) -> None:
    assert sanitise_csv_cell(raw) == expected


def test_csv_renderer_neutralises_formula_injection_in_findings(
    base_metadata: TenantMetadata,
) -> None:
    clean_report = run_audit(TenantSnapshot(metadata=base_metadata))
    malicious = AuditFinding(
        finding_id="FND-NHI-003-csvinj",
        rule_id="NHI-003",
        title="=SUM(A1:A10)",
        severity=Severity.CRITICAL,
        category=RiskCategory.PRIVILEGE_CONSENT,
        subject_id="20000000-0000-4000-8000-000000000088",
        subject_name='  =HYPERLINK("https://attacker.example/steal","Open")',
        subject_type=PrincipalType.SERVICE_PRINCIPAL,
        summary="Test CSV formula injection.",
        remediation_id="REM-003",
    )
    report = clean_report.model_copy(update={"findings": (malicious,)})
    rows = list(csv.reader(io.StringIO(render_csv_report(report))))
    parsed = dict(zip(rows[0], rows[1], strict=True))
    assert parsed["title"] == "'=SUM(A1:A10)"
    assert parsed["subject_name"] == '\'  =HYPERLINK("https://attacker.example/steal","Open")'
