"""Before-and-after audit report comparison and delta scoring engine."""

import json
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from entra_ai_audit import __version__
from entra_ai_audit.engine.rules import SEVERITY_RANK
from entra_ai_audit.engine.scoring import calculate_risk_summary
from entra_ai_audit.models.entities import ensure_utc
from entra_ai_audit.models.enums import Severity
from entra_ai_audit.models.findings import AuditFinding, AuditReport, CategoryScore


class DiffLoadError(Exception):
    """Raised when a baseline or current findings JSON file cannot be loaded."""


def _severity_counts(findings: Sequence[AuditFinding]) -> dict[str, int]:
    counts: dict[str, int] = {
        Severity.CRITICAL.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
    }
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def _sort_findings(findings: Sequence[AuditFinding]) -> tuple[AuditFinding, ...]:
    return tuple(
        sorted(
            findings,
            key=lambda f: (SEVERITY_RANK[f.severity], f.rule_id, f.subject_id, f.finding_id),
        )
    )


def finding_fingerprint(finding: AuditFinding) -> tuple[str, str]:
    """Return the stable matching key (rule_id, subject_id) for a finding."""
    return (finding.rule_id, finding.subject_id)


def format_score_delta(
    baseline_score: int,
    baseline_grade: str,
    current_score: int,
    current_grade: str,
) -> str:
    """Format a deterministic human-readable risk score delta summary."""
    delta = current_score - baseline_score
    sign = "+" if delta > 0 else ""
    return (
        f"{baseline_score} (Grade {baseline_grade}) -> "
        f"{current_score} (Grade {current_grade}), {sign}{delta} pts"
    )


class DiffReport(BaseModel):
    """Deterministic before-and-after diff between two Entra AI identity audit reports."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_version: str
    schema_version: str = "1.0.0"
    tenant_id: str
    tenant_display_name: str
    primary_domain: str
    baseline_as_of_date: datetime
    current_as_of_date: datetime
    baseline_source_mode: str
    current_source_mode: str
    baseline_risk_score: int = Field(..., ge=0, le=100)
    baseline_grade: str
    baseline_posture_rating: str
    current_risk_score: int = Field(..., ge=0, le=100)
    current_grade: str
    current_posture_rating: str
    score_delta: int
    score_delta_summary: str
    baseline_total_findings: int = Field(..., ge=0)
    current_total_findings: int = Field(..., ge=0)
    remediated_count: int = Field(..., ge=0)
    new_count: int = Field(..., ge=0)
    persistent_count: int = Field(..., ge=0)
    baseline_severity_counts: dict[str, int]
    current_severity_counts: dict[str, int]
    remediated_severity_counts: dict[str, int]
    new_severity_counts: dict[str, int]
    persistent_severity_counts: dict[str, int]
    baseline_category_scores: tuple[CategoryScore, ...]
    current_category_scores: tuple[CategoryScore, ...]
    remediated_findings: tuple[AuditFinding, ...]
    new_findings: tuple[AuditFinding, ...]
    persistent_findings: tuple[AuditFinding, ...]

    @field_validator("baseline_as_of_date", "current_as_of_date")
    @classmethod
    def _normalise_utc(cls, value: datetime) -> datetime:
        normalised = ensure_utc(value)
        assert normalised is not None
        return normalised


def load_audit_report(path: Path, *, label: str = "findings") -> AuditReport:
    """Load and validate an AuditReport JSON file for diff comparison."""
    if not path.exists():
        raise DiffLoadError(f"The {label} file does not exist: '{path}'")
    if not path.is_file():
        raise DiffLoadError(f"The {label} path is not a file: '{path}'")

    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DiffLoadError(f"Failed to read {label} file '{path}': {exc}") from exc

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise DiffLoadError(f"Malformed JSON in {label} file '{path}': {exc}") from exc

    if not isinstance(payload, dict):
        raise DiffLoadError(
            f"The {label} file '{path}' must contain a top-level AuditReport JSON object."
        )

    try:
        return AuditReport.model_validate(payload)
    except ValidationError as exc:
        raise DiffLoadError(
            f"Invalid AuditReport schema in {label} file '{path}': {exc.error_count()} "
            "validation error(s)."
        ) from exc


def compute_diff(baseline: AuditReport, current: AuditReport) -> DiffReport:
    """Compare baseline and current AuditReports and compute score and finding deltas."""
    baseline_summary = calculate_risk_summary(baseline.findings)
    current_summary = calculate_risk_summary(current.findings)

    baseline_map: dict[tuple[str, str], AuditFinding] = {
        finding_fingerprint(f): f for f in baseline.findings
    }
    current_map: dict[tuple[str, str], AuditFinding] = {
        finding_fingerprint(f): f for f in current.findings
    }

    remediated = _sort_findings([f for key, f in baseline_map.items() if key not in current_map])
    new = _sort_findings([f for key, f in current_map.items() if key not in baseline_map])
    persistent = _sort_findings([f for key, f in current_map.items() if key in baseline_map])

    score_delta = current_summary.risk_score - baseline_summary.risk_score
    delta_summary = format_score_delta(
        baseline_summary.risk_score,
        baseline_summary.grade,
        current_summary.risk_score,
        current_summary.grade,
    )

    return DiffReport(
        tool_version=__version__,
        schema_version=current.schema_version,
        tenant_id=current.tenant_id,
        tenant_display_name=current.tenant_display_name,
        primary_domain=current.primary_domain,
        baseline_as_of_date=baseline.as_of_date,
        current_as_of_date=current.as_of_date,
        baseline_source_mode=baseline.source_mode,
        current_source_mode=current.source_mode,
        baseline_risk_score=baseline_summary.risk_score,
        baseline_grade=baseline_summary.grade,
        baseline_posture_rating=baseline_summary.posture_rating,
        current_risk_score=current_summary.risk_score,
        current_grade=current_summary.grade,
        current_posture_rating=current_summary.posture_rating,
        score_delta=score_delta,
        score_delta_summary=delta_summary,
        baseline_total_findings=baseline_summary.total_findings,
        current_total_findings=current_summary.total_findings,
        remediated_count=len(remediated),
        new_count=len(new),
        persistent_count=len(persistent),
        baseline_severity_counts=baseline_summary.severity_counts,
        current_severity_counts=current_summary.severity_counts,
        remediated_severity_counts=_severity_counts(remediated),
        new_severity_counts=_severity_counts(new),
        persistent_severity_counts=_severity_counts(persistent),
        baseline_category_scores=baseline_summary.category_scores,
        current_category_scores=current_summary.category_scores,
        remediated_findings=remediated,
        new_findings=new,
        persistent_findings=persistent,
    )
