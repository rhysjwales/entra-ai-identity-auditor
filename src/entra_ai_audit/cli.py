"""Typer command-line interface for Entra AI Identity Threat Auditor."""

import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.markup import escape as rich_escape
from rich.table import Table

from entra_ai_audit import __version__
from entra_ai_audit.engine.diff import (
    DiffLoadError,
    DiffReport,
    compute_diff,
    load_audit_report,
)
from entra_ai_audit.engine.packs import parse_packs
from entra_ai_audit.engine.rules import SEVERITY_RANK
from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.ingest.loader import (
    SnapshotLoadError,
    load_demo_snapshot,
    load_remediated_snapshot,
    load_snapshot,
)
from entra_ai_audit.ingest.normalise import parse_iso_datetime
from entra_ai_audit.ingest.snapshot_writer import write_snapshot
from entra_ai_audit.models.enums import (
    ResetTier,
    Severity,
    VerificationMethod,
    VerificationOutcome,
)
from entra_ai_audit.models.findings import AuditReport
from entra_ai_audit.remediation.generator import RemediationError, generate_remediations
from entra_ai_audit.reporting.csv_renderer import write_csv_report
from entra_ai_audit.reporting.diff_renderer import (
    write_diff_csv,
    write_diff_html,
    write_diff_json,
    write_diff_markdown,
)
from entra_ai_audit.reporting.html_renderer import write_html_report
from entra_ai_audit.reporting.json_renderer import write_json_report
from entra_ai_audit.reporting.markdown_renderer import write_markdown_report
from entra_ai_audit.reset_guard.ledger import (
    LedgerCorruptionError,
    LedgerExistsError,
    LedgerNotInitialisedError,
    ResetGuardError,
    append_verification_record,
    init_ledger,
)
from entra_ai_audit.reset_guard.policy import (
    PolicyError,
    default_reset_policy,
    evaluate_reset_policy,
    load_policy,
    normalise_step_up_method,
)
from entra_ai_audit.reset_guard.verifier import verify_ledger

VALID_FORMATS: frozenset[str] = frozenset({"html", "md", "json", "csv"})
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

reset_guard_app = typer.Typer(
    name="reset-guard",
    help="Deepfake-resistant helpdesk reset verification guard and tamper-evident audit ledger.",
    add_completion=False,
)
app.add_typer(reset_guard_app, name="reset-guard")

console = Console()
err_console = Console(stderr=True)


def _parse_formats(raw_formats: str) -> tuple[str, ...]:
    items = [part.strip().lower() for part in raw_formats.split(",") if part.strip()]
    if not items:
        raise ValueError("At least one output format must be specified (html, md, json, csv).")
    invalid = [item for item in items if item not in VALID_FORMATS]
    if invalid:
        raise ValueError(
            f"Unsupported format(s): {', '.join(invalid)}. Valid options: html, md, json, csv."
        )
    deduped: list[str] = []
    for item in items:
        if item not in deduped:
            deduped.append(item)
    return tuple(deduped)


def _parse_fail_on(raw_fail_on: str, *, flag_name: str = "--fail-on") -> Severity | None:
    key = raw_fail_on.strip().lower()
    if key not in FAIL_ON_MAP:
        raise ValueError(
            f"Unsupported {flag_name} value '{raw_fail_on}'. "
            "Valid options: none, low, medium, high, critical."
        )
    return FAIL_ON_MAP[key]


def _parse_as_of(raw_as_of: str | None) -> datetime | None:
    if raw_as_of is None:
        return None
    parsed = parse_iso_datetime(raw_as_of)
    if parsed is None:
        raise ValueError(f"Invalid --as-of ISO-8601 timestamp '{raw_as_of}'.")
    return parsed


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
    if "csv" in selected_formats:
        written["CSV"] = write_csv_report(report, out_dir / "findings.csv")
    return written


def _write_diff_reports(
    diff_report: DiffReport,
    out_dir: Path,
    selected_formats: tuple[str, ...],
) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    if "html" in selected_formats:
        written["HTML"] = write_diff_html(diff_report, out_dir / "diff.html")
    if "md" in selected_formats:
        written["MD"] = write_diff_markdown(diff_report, out_dir / "diff.md")
    if "json" in selected_formats:
        written["JSON"] = write_diff_json(diff_report, out_dir / "diff.json")
    if "csv" in selected_formats:
        written["CSV"] = write_diff_csv(diff_report, out_dir / "diff.csv")
    return written


def _render_diff_terminal_summary(
    diff_report: DiffReport,
    written: dict[str, Path],
    *,
    is_demo: bool,
) -> None:
    mode_label = "offline before-and-after demo diff" if is_demo else "offline diff mode"
    console.print(
        f"[bold]Entra AI Identity Threat Auditor v{rich_escape(diff_report.tool_version)}[/bold] "
        f"({rich_escape(mode_label)})"
    )
    console.print(
        f"Tenant  : {rich_escape(diff_report.tenant_display_name)} "
        f"({rich_escape(diff_report.tenant_id)})\n"
        f"Window  : {diff_report.baseline_as_of_date.strftime('%Y-%m-%dT%H:%M:%SZ')} -> "
        f"{diff_report.current_as_of_date.strftime('%Y-%m-%dT%H:%M:%SZ')}\n"
        f"Delta   : [bold]{rich_escape(diff_report.score_delta_summary)}[/bold]"
    )

    table = Table(title=rich_escape(f"Posture Delta: {diff_report.score_delta_summary}"))
    table.add_column("Severity", style="bold")
    table.add_column("Baseline", justify="right")
    table.add_column("Current", justify="right")
    table.add_column("Remediated", justify="right", style="green")
    table.add_column("New", justify="right", style="red")
    table.add_column("Persistent", justify="right", style="yellow")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        table.add_row(
            sev,
            str(diff_report.baseline_severity_counts[sev]),
            str(diff_report.current_severity_counts[sev]),
            str(diff_report.remediated_severity_counts[sev]),
            str(diff_report.new_severity_counts[sev]),
            str(diff_report.persistent_severity_counts[sev]),
        )
    table.add_row(
        "TOTAL",
        str(diff_report.baseline_total_findings),
        str(diff_report.current_total_findings),
        str(diff_report.remediated_count),
        str(diff_report.new_count),
        str(diff_report.persistent_count),
        style="bold",
    )
    console.print(table)

    if diff_report.pack_deltas:
        pack_table = Table(title="Per-Pack Hygiene Delta")
        pack_table.add_column("Pack", style="bold")
        pack_table.add_column("Baseline", justify="right")
        pack_table.add_column("Current", justify="right")
        pack_table.add_column("Findings", justify="right")
        pack_table.add_column("Delta", justify="right")
        for pd in diff_report.pack_deltas:
            sign = "+" if pd.score_delta > 0 else ""
            pack_table.add_row(
                rich_escape(f"{pd.pack_name} ({pd.pack_id})"),
                f"{pd.baseline_score} ({pd.baseline_grade})",
                f"{pd.current_score} ({pd.current_grade})",
                f"{pd.baseline_finding_count} -> {pd.current_finding_count}",
                f"{sign}{pd.score_delta} pts",
            )
        console.print(pack_table)

    if diff_report.new_findings:
        console.print("[bold red]Newly Introduced Findings (Regressions):[/bold red]")
        for finding in diff_report.new_findings[:10]:
            console.print(
                rich_escape(
                    f"  [{finding.severity.value}] {finding.rule_id} - "
                    f"{finding.subject_name}: {finding.title}"
                )
            )

    console.print("[bold]Diff reports written:[/bold]")
    for fmt_label, path in written.items():
        console.print(f"  {fmt_label:<4}: {rich_escape(str(path))}")


def _check_fail_on_new(diff_report: DiffReport, threshold: Severity | None) -> int:
    if threshold is None:
        return 0
    threshold_rank = SEVERITY_RANK[threshold]
    breaching = [f for f in diff_report.new_findings if SEVERITY_RANK[f.severity] <= threshold_rank]
    if breaching:
        err_console.print(
            rich_escape(
                f"Regression gate triggered: {len(breaching)} newly introduced finding(s) "
                f"at or above threshold {threshold.value} (exiting with code 2)."
            )
        )
        return 2
    return 0


def _render_terminal_summary(report: AuditReport, written: dict[str, Path]) -> None:
    if report.source_mode == "demo":
        mode_label = "offline demo mode"
    elif report.source_mode == "microsoft_graph":
        mode_label = "Microsoft Graph read-only mode"
    else:
        mode_label = "offline snapshot"
    console.print(
        f"[bold]Entra AI Identity Threat Auditor v{rich_escape(report.tool_version)}[/bold] "
        f"({rich_escape(mode_label)})"
    )
    console.print(
        f"Tenant  : {rich_escape(report.tenant_display_name)} ({rich_escape(report.tenant_id)})\n"
        f"As-of   : {report.as_of_date.strftime('%Y-%m-%dT%H:%M:%SZ')}\n"
        f"Entities: {report.inventory.users} users | "
        f"{report.inventory.service_principals} service principals | "
        f"{report.inventory.managed_identities} managed identities | "
        f"{report.inventory.agent_blueprints} AI agent blueprints"
    )

    rs = report.risk_summary
    summary_table = Table(
        title=rich_escape(
            f"Tenant Risk Score: {rs.risk_score} / 100 [Grade {rs.grade} - {rs.posture_rating}]"
        )
    )
    summary_table.add_column("Risk Category", style="bold")
    summary_table.add_column("Score", justify="right")
    summary_table.add_column("Cap", justify="right")
    summary_table.add_column("Findings", justify="right")
    for cat in rs.category_scores:
        summary_table.add_row(
            rich_escape(cat.category.value),
            str(cat.capped_score),
            str(cat.cap),
            str(cat.finding_count),
        )
    console.print(summary_table)

    if rs.pack_scores:
        pack_table = Table(
            title=rich_escape(
                f"Modular Hygiene Pack Scorecards "
                f"({rs.rules_evaluated}/{rs.rules_total} rules, {rs.rule_coverage_pct}% coverage)"
            )
        )
        pack_table.add_column("Pack", style="bold")
        pack_table.add_column("Score", justify="right")
        pack_table.add_column("Grade", justify="center")
        pack_table.add_column("Findings", justify="right")
        pack_table.add_column("Coverage", justify="right")
        for ps in rs.pack_scores:
            pack_table.add_row(
                rich_escape(f"{ps.pack_name} ({ps.pack_id})"),
                f"{ps.score}/100",
                ps.grade,
                str(ps.finding_count),
                f"{ps.rules_evaluated}/{ps.total_rules} ({ps.coverage_pct}%)",
            )
        console.print(pack_table)

    if report.not_evaluated_checks:
        console.print(
            f"[yellow]Checks Not Evaluated ({len(report.not_evaluated_checks)}):[/yellow]"
        )
        for check in report.not_evaluated_checks:
            reason_val = check.reason.value if check.reason is not None else "unknown"
            console.print(
                rich_escape(f"  [{check.rule_id}] {reason_val}: {check.detail or check.title}")
            )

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
            console.print(rich_escape(f"  [{finding.rule_id}] {' -> '.join(finding.attack_path)}"))

    console.print("[bold]Reports written:[/bold]")
    for fmt_label, path in written.items():
        console.print(f"  {fmt_label:<4}: {rich_escape(str(path))}")


def _check_fail_on(report: AuditReport, threshold: Severity | None) -> int:
    if threshold is None:
        return 0
    threshold_rank = SEVERITY_RANK[threshold]
    breaching = [f for f in report.findings if SEVERITY_RANK[f.severity] <= threshold_rank]
    if breaching:
        err_console.print(
            rich_escape(
                f"Policy gate triggered: {len(breaching)} finding(s) at or above "
                f"threshold {threshold.value} (exiting with code 2)."
            )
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
    raw_packs: str = "all",
) -> int:
    try:
        selected_formats = _parse_formats(raw_formats)
        fail_threshold = _parse_fail_on(raw_fail_on)
        as_of_dt = _parse_as_of(raw_as_of)
        selected_packs = parse_packs(raw_packs)
        if is_demo:
            snapshot = load_demo_snapshot(as_of_override=as_of_dt)
        else:
            assert input_path is not None
            snapshot = load_snapshot(input_path, as_of_override=as_of_dt)
        report = run_audit(snapshot, packs=selected_packs)
        written = _write_reports(report, out_dir, selected_formats)
    except (
        SnapshotLoadError,
        ValidationError,
        ValueError,
        TypeError,
        AttributeError,
        OSError,
    ) as exc:
        err_console.print(f"[red]Error:[/red] {rich_escape(str(exc))}")
        return 1

    _render_terminal_summary(report, written)
    return _check_fail_on(report, fail_threshold)


def _execute_graph_pipeline(
    *,
    tenant_id: str,
    client_id: str | None,
    auth_mode: str,
    cert_path: Path | None,
    snapshot_out: Path | None,
    out_dir: Path,
    raw_formats: str,
    raw_fail_on: str,
    raw_as_of: str | None,
    strict_readonly: bool,
    max_pages: int,
    raw_packs: str = "all",
) -> int:
    from entra_ai_audit.ingest.graph_client import (
        GraphAuthError,
        GraphDependencyError,
        GraphPermissionGuardrailError,
        GraphRequestError,
        ReadOnlyGraphClient,
        acquire_access_token,
    )

    try:
        selected_formats = _parse_formats(raw_formats)
        fail_threshold = _parse_fail_on(raw_fail_on)
        as_of_dt = _parse_as_of(raw_as_of)
        selected_packs = parse_packs(raw_packs)
    except ValueError as exc:
        err_console.print(f"[red]Error:[/red] {rich_escape(str(exc))}")
        return 1

    try:
        console.print(
            rich_escape(
                f"Authenticating to Entra tenant '{tenant_id}' via {auth_mode} flow "
                "(read-only scopes only)..."
            )
        )
        access_token, granted_scopes, write_scopes = acquire_access_token(
            tenant_id=tenant_id,
            auth_mode=auth_mode,
            client_id=client_id,
            cert_path=cert_path,
            strict_readonly=strict_readonly,
            device_flow_callback=lambda msg: console.print(rich_escape(msg)),
        )
        if write_scopes:
            err_console.print(
                "[yellow]Warning:[/yellow] Broad token override enabled; write scope(s) present: "
                f"{rich_escape(', '.join(write_scopes))}"
            )
        else:
            console.print(
                rich_escape(
                    f"Read-only token check: PASS ({', '.join(granted_scopes) or 'read-only'})"
                )
            )

        with ReadOnlyGraphClient(
            access_token=access_token,
            strict_readonly=strict_readonly,
            max_pages=max_pages,
        ) as client:
            snapshot = client.collect_snapshot(as_of_date=as_of_dt)
            for warning in client.warnings:
                err_console.print(f"[yellow]Warning:[/yellow] {rich_escape(warning)}")

        if snapshot_out is not None:
            saved_dir = write_snapshot(snapshot, snapshot_out)
            console.print(f"Saved deterministic offline snapshot to: {rich_escape(str(saved_dir))}")

        report = run_audit(snapshot, packs=selected_packs)
        written = _write_reports(report, out_dir, selected_formats)
    except (GraphDependencyError, GraphAuthError, GraphPermissionGuardrailError) as exc:
        err_console.print(f"[red]Graph Error:[/red] {rich_escape(str(exc))}")
        return 4
    except (
        GraphRequestError,
        ValidationError,
        ValueError,
        TypeError,
        AttributeError,
        OSError,
    ) as exc:
        err_console.print(f"[red]Error:[/red] {rich_escape(str(exc))}")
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
            help="Comma-separated report formats (html, md, json, csv) when running with --demo.",
        ),
    ] = "html,md,json",
    fail_on: Annotated[
        str,
        typer.Option(
            "--fail-on",
            help="Exit with code 2 if findings meet or exceed severity (low, medium, high, critical, none).",
        ),
    ] = "none",
    packs: Annotated[
        str,
        typer.Option(
            "--packs",
            help="Comma-separated hygiene packs to evaluate (nhi, groups, pim, ca, all).",
        ),
    ] = "all",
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
            raw_packs=packs,
        )
        raise typer.Exit(code)

    typer.echo(ctx.get_help())
    raise typer.Exit(0)


@app.command("scan")
def scan(
    input_path: Annotated[
        Path | None,
        typer.Option(
            "--input",
            "-i",
            help="Path to an offline TenantSnapshot directory or JSON file.",
        ),
    ] = None,
    demo: Annotated[
        bool,
        typer.Option(
            "--demo",
            help="Run the bundled offline Severn Valley Logistics Ltd demo tenant.",
        ),
    ] = False,
    graph: Annotated[
        bool,
        typer.Option(
            "--graph",
            help="Collect a read-only live snapshot from Microsoft Graph (requires [graph] extra).",
        ),
    ] = False,
    tenant_id: Annotated[
        str | None,
        typer.Option(
            "--tenant-id",
            help="Microsoft Entra tenant ID (required with --graph).",
        ),
    ] = None,
    client_id: Annotated[
        str | None,
        typer.Option(
            "--client-id",
            help="Entra application (client) ID for Microsoft Graph authentication.",
        ),
    ] = None,
    auth_mode: Annotated[
        str,
        typer.Option(
            "--auth-mode",
            help="Graph auth mode: device-code, interactive, or client-credentials.",
        ),
    ] = "device-code",
    cert_path: Annotated[
        Path | None,
        typer.Option(
            "--cert-path",
            help="Path to PEM certificate + private key for client-credentials authentication.",
        ),
    ] = None,
    snapshot_out: Annotated[
        Path | None,
        typer.Option(
            "--snapshot-out",
            help="Optional directory to save the collected Graph snapshot for offline re-audits.",
        ),
    ] = None,
    strict_readonly: Annotated[
        bool,
        typer.Option(
            "--strict-readonly/--allow-broad-token",
            help="Abort with exit code 4 if access token contains write scopes (default: strict).",
        ),
    ] = True,
    max_pages: Annotated[
        int,
        typer.Option(
            "--max-pages",
            min=1,
            help="Safety cap on @odata.nextLink pagination requests per Graph endpoint.",
        ),
    ] = 500,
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
            help="Comma-separated report formats (html, md, json, csv).",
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
    packs: Annotated[
        str,
        typer.Option(
            "--packs",
            help="Comma-separated hygiene packs to evaluate (nhi, groups, pim, ca, all).",
        ),
    ] = "all",
) -> None:
    """Audit an offline Entra ID snapshot, bundled demo, or read-only live Graph snapshot."""
    if demo and (input_path is not None or graph):
        err_console.print("[red]Error:[/red] Cannot combine --demo with --input or --graph.")
        raise typer.Exit(1)

    if graph and input_path is not None:
        err_console.print("[red]Error:[/red] Cannot combine --input with --graph.")
        raise typer.Exit(1)

    if demo:
        code = _execute_pipeline(
            is_demo=True,
            input_path=None,
            out_dir=out,
            raw_formats=formats,
            raw_fail_on=fail_on,
            raw_as_of=as_of,
            raw_packs=packs,
        )
        raise typer.Exit(code)

    if graph:
        if not tenant_id:
            err_console.print("[red]Error:[/red] --tenant-id is required when using --graph.")
            raise typer.Exit(1)
        code = _execute_graph_pipeline(
            tenant_id=tenant_id,
            client_id=client_id,
            auth_mode=auth_mode,
            cert_path=cert_path,
            snapshot_out=snapshot_out,
            out_dir=out,
            raw_formats=formats,
            raw_fail_on=fail_on,
            raw_as_of=as_of,
            strict_readonly=strict_readonly,
            max_pages=max_pages,
            raw_packs=packs,
        )
        raise typer.Exit(code)

    if input_path is None:
        err_console.print(
            "[red]Error:[/red] Supply --input <path> for offline analysis, --demo for the "
            "bundled demo tenant, or --graph --tenant-id <id> for read-only Graph collection."
        )
        raise typer.Exit(1)

    code = _execute_pipeline(
        is_demo=False,
        input_path=input_path,
        out_dir=out,
        raw_formats=formats,
        raw_fail_on=fail_on,
        raw_as_of=as_of,
        raw_packs=packs,
    )
    raise typer.Exit(code)


@app.command("diff")
def diff(
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline",
            "-b",
            help="Path to the older baseline findings.json file.",
        ),
    ] = None,
    current: Annotated[
        Path | None,
        typer.Option(
            "--current",
            "-c",
            help="Path to the newer current findings.json file.",
        ),
    ] = None,
    demo: Annotated[
        bool,
        typer.Option(
            "--demo",
            help="Compare the bundled demo tenant (baseline) against the remediated tenant (current).",
        ),
    ] = False,
    out: Annotated[
        Path,
        typer.Option(
            "--out",
            "-o",
            help="Output directory for generated diff reports.",
        ),
    ] = Path("./diff-output"),
    formats: Annotated[
        str,
        typer.Option(
            "--format",
            help="Comma-separated diff report formats (html, md, json, csv).",
        ),
    ] = "html,md,json",
    fail_on_new: Annotated[
        str,
        typer.Option(
            "--fail-on-new",
            help="Exit with code 2 if any newly introduced finding meets or exceeds severity "
            "(low, medium, high, critical, none).",
        ),
    ] = "none",
    packs: Annotated[
        str,
        typer.Option(
            "--packs",
            help="Comma-separated hygiene packs to compare (nhi, groups, pim, ca, all).",
        ),
    ] = "all",
) -> None:
    """Compare baseline and current findings.json outputs to track remediation and regressions."""
    if demo and (baseline is not None or current is not None):
        err_console.print("[red]Error:[/red] Cannot combine --demo with --baseline or --current.")
        raise typer.Exit(1)

    if not demo and (baseline is None or current is None):
        err_console.print(
            "[red]Error:[/red] Supply both --baseline <old_findings.json> and "
            "--current <new_findings.json>, or use --demo."
        )
        raise typer.Exit(1)

    try:
        selected_formats = _parse_formats(formats)
        fail_threshold = _parse_fail_on(fail_on_new, flag_name="--fail-on-new")
        selected_packs = parse_packs(packs)
        if demo:
            baseline_report = run_audit(load_demo_snapshot(), packs=selected_packs)
            current_report = run_audit(load_remediated_snapshot(), packs=selected_packs)
        else:
            assert baseline is not None and current is not None
            baseline_report = load_audit_report(baseline, label="baseline")
            current_report = load_audit_report(current, label="current")

        diff_report = compute_diff(baseline_report, current_report, packs=selected_packs)
        written = _write_diff_reports(diff_report, out, selected_formats)
    except (
        DiffLoadError,
        SnapshotLoadError,
        ValidationError,
        ValueError,
        TypeError,
        AttributeError,
        OSError,
    ) as exc:
        err_console.print(f"[red]Error:[/red] {rich_escape(str(exc))}")
        raise typer.Exit(1) from exc

    _render_diff_terminal_summary(diff_report, written, is_demo=demo)
    raise typer.Exit(_check_fail_on_new(diff_report, fail_threshold))


@app.command("remediate")
def remediate(
    findings: Annotated[
        Path,
        typer.Option(
            "--findings",
            help="Path to findings.json generated by entra-ai-audit.",
        ),
    ],
    out: Annotated[
        Path,
        typer.Option(
            "--out",
            "-o",
            help="Output directory for generated PowerShell 7 scripts and remediation-index.md.",
        ),
    ],
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run/--no-dry-run",
            help="Default strictly to dry-run (-WhatIf) mode (generated scripts always require -Execute).",
        ),
    ] = True,
    rule: Annotated[
        str | None,
        typer.Option(
            "--rule",
            help="Optional rule ID filter (e.g. NHI-001) to generate scripts for a single rule.",
        ),
    ] = None,
    packs: Annotated[
        str,
        typer.Option(
            "--packs",
            help="Comma-separated hygiene packs to generate scripts for (nhi, groups, pim, ca, all).",
        ),
    ] = "all",
) -> None:
    """Generate dry-run (-WhatIf) PowerShell 7 / Microsoft.Graph remediation scripts."""
    try:
        selected_packs = parse_packs(packs)
        result = generate_remediations(
            findings,
            out,
            dry_run=dry_run,
            rule_filter=rule,
            packs=selected_packs,
        )
    except (RemediationError, OSError, ValueError) as exc:
        err_console.print(f"[red]Error:[/red] {rich_escape(str(exc))}")
        raise typer.Exit(1) from exc

    mode_text = "DRY-RUN / -WhatIf mode" if result.dry_run else "standard mode (-WhatIf default)"
    console.print(
        f"[bold]Entra AI Identity Threat Auditor v{rich_escape(__version__)}[/bold] "
        f"({rich_escape(f'remediation generator, {mode_text}')})"
    )
    console.print(
        f"Loaded {len(result.report.findings)} finding(s) for "
        f"{rich_escape(result.report.tenant_display_name)} ({rich_escape(result.report.tenant_id)})"
    )
    console.print(
        f"Generated {len(result.scripts)} PowerShell 7 script(s) in "
        f"{rich_escape(str(result.output_dir))} (all default to -WhatIf):"
    )
    for item in result.scripts:
        console.print(
            rich_escape(
                f"  {item.filename}  [{item.finding.rule_id} / {item.finding.severity.value}]"
            )
        )
    console.print(f"Manifest written to: {rich_escape(str(result.manifest_path))}")
    raise typer.Exit(0)


@reset_guard_app.command("init")
def reset_guard_init(
    audit_log: Annotated[
        Path,
        typer.Option(
            "--audit-log",
            "--log",
            help="Path to the tamper-evident reset-audit.jsonl ledger.",
        ),
    ] = Path("./reset-audit.jsonl"),
    policy: Annotated[
        Path | None,
        typer.Option(
            "--policy",
            help="Path to reset-policy.json (defaults to reset-policy.json next to --audit-log).",
        ),
    ] = None,
) -> None:
    """Initialise default UK SME reset policy tiers and write the genesis ledger entry."""
    try:
        genesis, policy_path, policy_written = init_ledger(audit_log, policy_path=policy)
    except (LedgerExistsError, ResetGuardError, OSError) as exc:
        err_console.print(f"[red]Error:[/red] {rich_escape(str(exc))}")
        raise typer.Exit(1) from exc

    console.print(f"Initialised reset-guard ledger: {rich_escape(str(audit_log))}")
    console.print(
        f"Genesis entry written: sequence=#{genesis.sequence} "
        f"(entry_hash={genesis.entry_hash[:12]}...{genesis.entry_hash[-8:]})"
    )
    if policy_written:
        console.print(f"Wrote default UK SME policy tiers: {rich_escape(str(policy_path))}")
    else:
        console.print(f"Preserved existing policy configuration: {rich_escape(str(policy_path))}")
    raise typer.Exit(0)


def _derive_user_id(user_upn: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"entra-user:{user_upn.strip().lower()}"))


def _stdin_is_tty() -> bool:
    return bool(sys.stdin.isatty())


@reset_guard_app.command("verify")
def reset_guard_verify(
    user: Annotated[
        str | None,
        typer.Option("--user", help="Target user principal name (UPN)."),
    ] = None,
    user_id: Annotated[
        str | None,
        typer.Option(
            "--user-id",
            help="Target Entra user Object ID (derived deterministically if omitted).",
        ),
    ] = None,
    tier: Annotated[
        ResetTier | None,
        typer.Option("--tier", help="Verification policy tier: standard or privileged."),
    ] = None,
    operator: Annotated[
        str | None,
        typer.Option("--operator", help="Helpdesk operator identifier."),
    ] = None,
    ticket: Annotated[
        str | None,
        typer.Option("--ticket", help="Service desk incident or change ticket ID."),
    ] = None,
    verified_id_ref: Annotated[
        str | None,
        typer.Option("--verified-id-ref", help="Entra Verified ID presentation reference."),
    ] = None,
    manager_callback_ref: Annotated[
        str | None,
        typer.Option(
            "--manager-callback-ref",
            help="Independent manager or peer-admin callback reference.",
        ),
    ] = None,
    peer_admin_callback_ref: Annotated[
        str | None,
        typer.Option(
            "--peer-admin-callback-ref",
            help="Independent peer-administrator callback reference (privileged tier).",
        ),
    ] = None,
    step_up_method: Annotated[
        str | None,
        typer.Option(
            "--step-up-method",
            help="Step-up verification method (e.g. fido2_step_up, hardware, out_of_band_token).",
        ),
    ] = None,
    step_up_ref: Annotated[
        str | None,
        typer.Option("--step-up-ref", help="FIDO2/hardware step-up verification reference."),
    ] = None,
    out_of_band_ref: Annotated[
        str | None,
        typer.Option("--out-of-band-ref", help="Out-of-band approval token reference."),
    ] = None,
    directory_contact_confirmed: Annotated[
        bool | None,
        typer.Option(
            "--directory-contact-confirmed/--no-directory-contact-confirmed",
            help="Attest that callback numbers were sourced from Entra ID or HRIS, never the caller.",
        ),
    ] = None,
    audit_log: Annotated[
        Path,
        typer.Option(
            "--audit-log",
            "--log",
            help="Path to reset-audit.jsonl ledger.",
        ),
    ] = Path("./reset-audit.jsonl"),
    policy: Annotated[
        Path | None,
        typer.Option(
            "--policy",
            help="Path to reset-policy.json (defaults to reset-policy.json next to --audit-log).",
        ),
    ] = None,
    non_interactive: Annotated[
        bool,
        typer.Option(
            "--non-interactive",
            help="Disable interactive prompts even when stdin is a TTY.",
        ),
    ] = False,
) -> None:
    """Enforce deepfake-resistant out-of-band reset checks and append to the audit ledger."""
    if not audit_log.is_file() or audit_log.stat().st_size == 0:
        escaped_log = rich_escape(str(audit_log))
        err_console.print(
            f"[red]Error:[/red] Audit ledger '{escaped_log}' is not initialised. "
            f"Run 'entra-ai-audit reset-guard init --audit-log {escaped_log}' first."
        )
        raise typer.Exit(1)

    # Load policy
    resolved_policy_path = policy if policy is not None else audit_log.parent / "reset-policy.json"
    try:
        if policy is not None:
            policy_config = load_policy(policy)
        elif resolved_policy_path.is_file():
            policy_config = load_policy(resolved_policy_path)
        else:
            policy_config = default_reset_policy()
    except PolicyError as exc:
        err_console.print(f"[red]Error:[/red] {rich_escape(str(exc))}")
        raise typer.Exit(1) from exc

    any_verification_flag_given = any(
        value is not None
        for value in (
            verified_id_ref,
            manager_callback_ref,
            peer_admin_callback_ref,
            step_up_method,
            step_up_ref,
            out_of_band_ref,
            directory_contact_confirmed,
        )
    )
    all_metadata_given = user is not None and operator is not None and ticket is not None
    is_interactive = (
        not non_interactive
        and _stdin_is_tty()
        and not (all_metadata_given and any_verification_flag_given)
    )

    # Interactive guided prompts when stdin is a TTY and fields are missing
    if is_interactive:
        if user is None:
            user = typer.prompt("Target user UPN")
        if tier is None:
            raw_tier = typer.prompt("Policy tier (standard/privileged)", default="standard")
            try:
                tier = ResetTier(raw_tier.strip().lower())
            except ValueError as exc:
                err_console.print(
                    f"[red]Error:[/red] Invalid tier '{rich_escape(raw_tier)}'. "
                    "Choose standard or privileged."
                )
                raise typer.Exit(1) from exc
        if ticket is None:
            ticket = typer.prompt("Service desk ticket ID")
        if operator is None:
            operator = typer.prompt("Helpdesk operator ID")
        if directory_contact_confirmed is None:
            directory_contact_confirmed = typer.confirm(
                "Confirm callback details were sourced from Entra ID or HRIS (never the caller)",
                default=False,
            )
        if verified_id_ref is None:
            entered_vid = typer.prompt(
                "Entra Verified ID presentation reference (leave blank if unavailable)",
                default="",
                show_default=False,
            )
            verified_id_ref = entered_vid.strip() or None
        if manager_callback_ref is None and peer_admin_callback_ref is None:
            prompt_label = (
                "Independent peer-admin or manager callback reference (leave blank if unavailable)"
                if tier == ResetTier.PRIVILEGED
                else "Independent line-manager callback reference (leave blank if unavailable)"
            )
            entered_cb = typer.prompt(prompt_label, default="", show_default=False)
            manager_callback_ref = entered_cb.strip() or None
        if tier == ResetTier.PRIVILEGED:
            if step_up_ref is None:
                entered_step = typer.prompt(
                    "FIDO2/hardware step-up verification reference (leave blank if unavailable)",
                    default="",
                    show_default=False,
                )
                step_up_ref = entered_step.strip() or None
                if step_up_ref and step_up_method is None:
                    step_up_method = "fido2_step_up"
        elif out_of_band_ref is None and verified_id_ref is None:
            entered_oob = typer.prompt(
                "Out-of-band approval token reference (leave blank if unavailable)",
                default="",
                show_default=False,
            )
            out_of_band_ref = entered_oob.strip() or None

    # Validate required metadata for non-interactive or incomplete invocations
    missing_meta = [
        flag
        for flag, val in (
            ("--user", user),
            ("--operator", operator),
            ("--ticket", ticket),
        )
        if not val or not val.strip()
    ]
    if missing_meta:
        err_console.print(
            f"[red]Error:[/red] Missing required flag(s) in non-interactive mode: "
            f"{', '.join(missing_meta)}."
        )
        raise typer.Exit(1)

    assert user is not None and operator is not None and ticket is not None
    effective_tier = tier if tier is not None else ResetTier.STANDARD
    effective_user_id = user_id.strip() if user_id and user_id.strip() else _derive_user_id(user)
    contact_confirmed = bool(directory_contact_confirmed)

    checks_completed: list[VerificationMethod] = []
    if verified_id_ref and verified_id_ref.strip():
        checks_completed.append(VerificationMethod.ENTRA_VERIFIED_ID)
    if manager_callback_ref and manager_callback_ref.strip():
        checks_completed.append(VerificationMethod.MANAGER_CALLBACK)
    if peer_admin_callback_ref and peer_admin_callback_ref.strip():
        checks_completed.append(VerificationMethod.PEER_ADMIN_CALLBACK)
    if out_of_band_ref and out_of_band_ref.strip():
        checks_completed.append(VerificationMethod.OUT_OF_BAND_TOKEN)

    resolved_step_method, rejected_step_method = normalise_step_up_method(step_up_method)
    if step_up_ref and step_up_ref.strip():
        if resolved_step_method is not None:
            checks_completed.append(resolved_step_method)
        elif rejected_step_method is None:
            # Fail closed: never credit FIDO2 step-up implicitly when --step-up-method is omitted.
            err_console.print(
                "[red]Error:[/red] --step-up-method is required whenever --step-up-ref is "
                "supplied (for example --step-up-method fido2_step_up). Refusing to credit "
                "FIDO2 step-up implicitly."
            )
            raise typer.Exit(1)

    try:
        evaluation = evaluate_reset_policy(
            policy_config,
            effective_tier,
            checks_completed=checks_completed,
            directory_contact_confirmed=contact_confirmed,
            rejected_step_up_method=rejected_step_method,
        )
        stored_manager_ref = (
            manager_callback_ref.strip()
            if manager_callback_ref and manager_callback_ref.strip()
            else None
        )
        stored_peer_admin_ref = (
            peer_admin_callback_ref.strip()
            if peer_admin_callback_ref and peer_admin_callback_ref.strip()
            else None
        )
        stored_step_ref = (
            step_up_ref.strip()
            if step_up_ref and step_up_ref.strip()
            else (out_of_band_ref.strip() if out_of_band_ref and out_of_band_ref.strip() else None)
        )
        record = append_verification_record(
            audit_log,
            ticket_id=ticket.strip(),
            operator_id=operator.strip(),
            target_user_id=effective_user_id,
            target_upn=user.strip(),
            policy_tier=effective_tier,
            checks_required=evaluation.checks_required,
            checks_completed=evaluation.checks_completed,
            directory_contact_confirmed=contact_confirmed,
            verified_id_presentation_ref=(
                verified_id_ref.strip() if verified_id_ref and verified_id_ref.strip() else None
            ),
            manager_callback_ref=stored_manager_ref,
            peer_admin_callback_ref=stored_peer_admin_ref,
            step_up_ref=stored_step_ref,
            outcome=evaluation.outcome,
            denial_reason=evaluation.denial_reason,
        )
    except (
        PolicyError,
        LedgerNotInitialisedError,
        LedgerCorruptionError,
        ResetGuardError,
        ValueError,
        OSError,
    ) as exc:
        err_console.print(f"[red]Error:[/red] {rich_escape(str(exc))}")
        raise typer.Exit(1) from exc

    console.print(f"Policy tier          : {rich_escape(effective_tier.value.upper())}")
    console.print(f"Verification Outcome : {rich_escape(record.outcome.value)}")
    if record.denial_reason:
        err_console.print(f"Denial Reason        : {rich_escape(record.denial_reason)}")
    console.print(
        f"Appended record #{record.sequence} "
        f"(entry_hash={record.entry_hash[:12]}...{record.entry_hash[-8:]}) "
        f"to {rich_escape(str(audit_log))}"
    )

    raise typer.Exit(0 if record.outcome == VerificationOutcome.APPROVED else 2)


@reset_guard_app.command("audit-verify")
def reset_guard_audit_verify(
    audit_log: Annotated[
        Path,
        typer.Option(
            "--audit-log",
            "--log",
            help="Path to reset-audit.jsonl ledger to verify.",
        ),
    ] = Path("./reset-audit.jsonl"),
) -> None:
    """Verify SHA-256 hash chain integrity across every line of reset-audit.jsonl."""
    if not audit_log.is_file():
        err_console.print(
            f"[red]Error:[/red] Audit ledger not found: '{rich_escape(str(audit_log))}'"
        )
        raise typer.Exit(1)

    try:
        result = verify_ledger(audit_log)
    except OSError as exc:
        err_console.print(
            f"[red]Error:[/red] Failed to read audit ledger '{rich_escape(str(audit_log))}': "
            f"{rich_escape(str(exc))}"
        )
        raise typer.Exit(1) from exc

    for warning in result.warnings:
        err_console.print(f"[yellow]Warning:[/yellow] {rich_escape(warning)}")

    if not result.is_valid:
        err_console.print(f"[red]Ledger verification FAILED:[/red] {rich_escape(str(audit_log))}")
        for issue in result.issues:
            err_console.print(f"  Line {issue.line_number}: {rich_escape(issue.reason)}")
        raise typer.Exit(3)

    assert result.latest_hash is not None
    console.print(f"Ledger verified : {rich_escape(str(audit_log))}")
    console.print(
        f"Records checked : {result.records_checked} "
        f"(sequence {result.first_sequence}..{result.last_sequence})"
    )
    console.print(
        f"Hash chain      : VALID (genesis -> {result.latest_hash[:12]}...{result.latest_hash[-8:]})"
    )
    raise typer.Exit(0)
