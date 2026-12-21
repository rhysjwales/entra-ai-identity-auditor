"""Typer command-line interface for Entra AI Identity Threat Auditor."""

from datetime import datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from entra_ai_audit import __version__
from entra_ai_audit.engine.rules import SEVERITY_RANK
from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.ingest.loader import (
    SnapshotLoadError,
    load_demo_snapshot,
    load_snapshot,
)
from entra_ai_audit.models.enums import Severity
from entra_ai_audit.models.findings import AuditReport
from entra_ai_audit.reporting.html_renderer import write_html_report
from entra_ai_audit.reporting.json_renderer import write_json_report
from entra_ai_audit.reporting.markdown_renderer import write_markdown_report

VALID_FORMATS: frozenset[str] = frozenset({"html", "md", "json"})
FAIL_ON_MAP: dict[str, Severity | None] = {
    "none": None,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}

app = typer.Typer(
    name="entra-ai-audit",
    help="Offline-first Microsoft Entra ID AI agent and non-human identity threat auditor.",
    add_completion=False,
)

console = Console()
err_console = Console(stderr=True)


def _parse_formats(raw_formats: str) -> tuple[str, ...]:
    items = [part.strip().lower() for part in raw_formats.split(",") if part.strip()]
    if not items:
        raise ValueError("At least one output format must be specified (html, md, json).")
    invalid = [item for item in items if item not in VALID_FORMATS]
    if invalid:
        raise ValueError(
            f"Unsupported format(s): {', '.join(invalid)}. Valid options: html, md, json."
        )
    deduped: list[str] = []
    for item in items:
        if item not in deduped:
            deduped.append(item)
    return tuple(deduped)


def _parse_fail_on(raw_fail_on: str) -> Severity | None:
    key = raw_fail_on.strip().lower()
    if key not in FAIL_ON_MAP:
        raise ValueError(
            f"Unsupported --fail-on value '{raw_fail_on}'. "
            "Valid options: none, low, medium, high, critical."
        )
    return FAIL_ON_MAP[key]


def _parse_as_of(raw_as_of: str | None) -> datetime | None:
    if raw_as_of is None:
        return None
    normalised = raw_as_of.strip()
    if normalised.endswith("Z"):
        normalised = f"{normalised[:-1]}+00:00"
    try:
        return datetime.fromisoformat(normalised)
    except ValueError as exc:
        raise ValueError(f"Invalid --as-of ISO-8601 timestamp '{raw_as_of}': {exc}") from exc


def _write_reports(
    report: AuditReport,
    out_dir: Path,
    selected_formats: tuple[str, ...],
) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    if "html" in selected_formats:
        written["HTML"] = write_html_report(report, out_dir / "report.html")
    if "md" in selected_formats:
        written["MD"] = write_markdown_report(report, out_dir / "report.md")
    if "json" in selected_formats:
        written["JSON"] = write_json_report(report, out_dir / "findings.json")
    return written


def _render_terminal_summary(report: AuditReport, written: dict[str, Path]) -> None:
    mode_label = "offline demo mode" if report.source_mode == "demo" else "offline snapshot"
    console.print(
        f"[bold]Entra AI Identity Threat Auditor v{report.tool_version}[/bold] ({mode_label})"
    )
    console.print(
        f"Tenant  : {report.tenant_display_name} ({report.tenant_id})\n"
        f"As-of   : {report.as_of_date.strftime('%Y-%m-%dT%H:%M:%SZ')}\n"
        f"Entities: {report.inventory.users} users | "
        f"{report.inventory.service_principals} service principals | "
        f"{report.inventory.managed_identities} managed identities | "
        f"{report.inventory.agent_blueprints} AI agent blueprints"
    )

    rs = report.risk_summary
    summary_table = Table(
        title=f"Tenant Risk Score: {rs.risk_score} / 100 [Grade {rs.grade} - {rs.posture_rating}]"
    )
    summary_table.add_column("Risk Category", style="bold")
    summary_table.add_column("Score", justify="right")
    summary_table.add_column("Cap", justify="right")
    summary_table.add_column("Findings", justify="right")
    for cat in rs.category_scores:
        summary_table.add_row(
            cat.category.value,
            str(cat.capped_score),
            str(cat.cap),
            str(cat.finding_count),
        )
    console.print(summary_table)

    sev = rs.severity_counts
    console.print(
        f"Findings Summary ({rs.total_findings} total): "
        f"CRITICAL: {sev['CRITICAL']} | HIGH: {sev['HIGH']} | "
        f"MEDIUM: {sev['MEDIUM']} | LOW: {sev['LOW']}"
    )

    attack_findings = [f for f in report.findings if f.rule_id == "NHI-001" and f.attack_path]
    if attack_findings:
        console.print("[bold]Top Attack Paths Detected:[/bold]")
        for finding in attack_findings[:5]:
            console.print(f"  [{finding.rule_id}] {' -> '.join(finding.attack_path)}")

    console.print("[bold]Reports written:[/bold]")
    for fmt_label, path in written.items():
        console.print(f"  {fmt_label:<4}: {path}")


def _check_fail_on(report: AuditReport, threshold: Severity | None) -> int:
    if threshold is None:
        return 0
    threshold_rank = SEVERITY_RANK[threshold]
    breaching = [f for f in report.findings if SEVERITY_RANK[f.severity] <= threshold_rank]
    if breaching:
        err_console.print(
            f"Policy gate triggered: {len(breaching)} finding(s) at or above "
            f"threshold {threshold.value} (exiting with code 2)."
        )
        return 2
    return 0


def _execute_pipeline(
    *,
    is_demo: bool,
    input_path: Path | None,
    out_dir: Path,
    raw_formats: str,
    raw_fail_on: str,
    raw_as_of: str | None = None,
) -> int:
    try:
        selected_formats = _parse_formats(raw_formats)
        fail_threshold = _parse_fail_on(raw_fail_on)
        as_of_dt = _parse_as_of(raw_as_of)
        if is_demo:
            snapshot = load_demo_snapshot(as_of_override=as_of_dt)
        else:
            assert input_path is not None
            snapshot = load_snapshot(input_path, as_of_override=as_of_dt)
        report = run_audit(snapshot)
        written = _write_reports(report, out_dir, selected_formats)
    except (SnapshotLoadError, ValueError, OSError) as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        return 1

    _render_terminal_summary(report, written)
    return _check_fail_on(report, fail_threshold)


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    demo: Annotated[
        bool,
        typer.Option(
            "--demo",
            help="Run the bundled offline Severn Valley Logistics Ltd demo tenant.",
        ),
    ] = False,
    out: Annotated[
        Path,
        typer.Option(
            "--out",
            "-o",
            help="Output directory for generated reports when running with --demo.",
        ),
    ] = Path("./demo-output"),
    formats: Annotated[
        str,
        typer.Option(
            "--format",
            help="Comma-separated report formats (html, md, json) when running with --demo.",
        ),
    ] = "html,md,json",
    fail_on: Annotated[
        str,
        typer.Option(
            "--fail-on",
            help="Exit with code 2 if findings meet or exceed severity (low, medium, high, critical, none).",
        ),
    ] = "none",
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            help="Display tool version and exit.",
        ),
    ] = False,
) -> None:
    """Offline Microsoft Entra ID AI agent and non-human identity threat auditor."""
    if version:
        typer.echo(f"entra-ai-audit {__version__}")
        raise typer.Exit(0)

    if ctx.invoked_subcommand is not None:
        if demo:
            err_console.print("[red]Error:[/red] Cannot combine --demo with a subcommand.")
            raise typer.Exit(1)
        return

    if demo:
        code = _execute_pipeline(
            is_demo=True,
            input_path=None,
            out_dir=out,
            raw_formats=formats,
            raw_fail_on=fail_on,
        )
        raise typer.Exit(code)

    typer.echo(ctx.get_help())
    raise typer.Exit(0)


@app.command("scan")
def scan(
    input_path: Annotated[
        Path,
        typer.Option(
            "--input",
            "-i",
            help="Path to an offline TenantSnapshot directory or JSON file.",
        ),
    ],
    out: Annotated[
        Path,
        typer.Option(
            "--out",
            "-o",
            help="Output directory for generated reports.",
        ),
    ] = Path("./audit-output"),
    formats: Annotated[
        str,
        typer.Option(
            "--format",
            help="Comma-separated report formats (html, md, json).",
        ),
    ] = "html,md,json",
    fail_on: Annotated[
        str,
        typer.Option(
            "--fail-on",
            help="Exit with code 2 if findings meet or exceed severity (low, medium, high, critical, none).",
        ),
    ] = "none",
    as_of: Annotated[
        str | None,
        typer.Option(
            "--as-of",
            help="Optional ISO-8601 UTC timestamp overriding snapshot metadata.as_of_date.",
        ),
    ] = None,
) -> None:
    """Audit an offline Microsoft Entra ID snapshot directory or JSON file."""
    code = _execute_pipeline(
        is_demo=False,
        input_path=input_path,
        out_dir=out,
        raw_formats=formats,
        raw_fail_on=fail_on,
        raw_as_of=as_of,
    )
    raise typer.Exit(code)
