"""Before-and-after audit report comparison and pack-aware delta scoring engine."""

import json
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from entra_ai_audit import __version__
from entra_ai_audit.engine.packs import PACK_ORDER, pack_for_rule
from entra_ai_audit.engine.rules import SEVERITY_RANK
from entra_ai_audit.engine.scoring import (
    calculate_composite_score,
    calculate_nhi_category_scores,
    calculate_pack_score,
    grade_for_score,
)
from entra_ai_audit.models.entities import ensure_utc
from entra_ai_audit.models.enums import Severity
from entra_ai_audit.models.findings import AuditFinding, AuditReport, CategoryScore, PackScore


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


def finding_fingerprint(finding: AuditFinding) -> tuple[str, str, str]:
    """Return the stable matching key (rule_id, subject_id, finding_id) for a finding."""
    return (finding.rule_id, finding.subject_id, finding.finding_id)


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


class PackScoreDelta(BaseModel):
    """Before-and-after comparison for a single hygiene pack."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    pack_id: str
    pack_name: str
    weight: float = Field(..., ge=0.0, le=1.0)
    baseline_score: int = Field(..., ge=0, le=100)
    baseline_grade: str
    baseline_finding_count: int = Field(..., ge=0)
    current_score: int = Field(..., ge=0, le=100)
    current_grade: str
    current_finding_count: int = Field(..., ge=0)
    score_delta: int


class DiffReport(BaseModel):
    """Deterministic before-and-after diff between two Entra identity audit reports."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_version: str
    schema_version: str = "2.0.0"
    tenant_id: str
    tenant_display_name: str
    primary_domain: str
    baseline_as_of_date: datetime
    current_as_of_date: datetime
    baseline_source_mode: str
    current_source_mode: str
    compared_packs: tuple[str, ...] = ()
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
    pack_deltas: tuple[PackScoreDelta, ...] = ()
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


def _evaluated_packs_for_report(report: AuditReport) -> tuple[str, ...]:
    if report.risk_summary.evaluated_packs:
        return tuple(p for p in PACK_ORDER if p in set(report.risk_summary.evaluated_packs))
    inferred = {pack_for_rule(f.rule_id) for f in report.findings}
    inferred.add("nhi")
    return tuple(p for p in PACK_ORDER if p in inferred)


def compute_diff(
    baseline: AuditReport,
    current: AuditReport,
    *,
    packs: Sequence[str] | None = None,
) -> DiffReport:
    """Compare baseline and current AuditReports over packs evaluated in both snapshots."""
    base_eval_packs = set(_evaluated_packs_for_report(baseline))
    cur_eval_packs = set(_evaluated_packs_for_report(current))

    common_set = base_eval_packs & cur_eval_packs
    if packs is not None:
        common_set &= set(packs)

    compared_packs = tuple(p for p in PACK_ORDER if p in common_set)
    if not compared_packs:
        # Fall back to union if caller requested packs with zero overlap
        fallback_set = set(packs) if packs is not None else (base_eval_packs | cur_eval_packs)
        compared_packs = tuple(p for p in PACK_ORDER if p in fallback_set) or ("nhi",)

    compared_set = set(compared_packs)
    base_findings = tuple(f for f in baseline.findings if pack_for_rule(f.rule_id) in compared_set)
    cur_findings = tuple(f for f in current.findings if pack_for_rule(f.rule_id) in compared_set)

    base_pack_scores: list[PackScore] = []
    cur_pack_scores: list[PackScore] = []
    pack_deltas: list[PackScoreDelta] = []

    for pack_id in compared_packs:
        b_items = [f for f in base_findings if pack_for_rule(f.rule_id) == pack_id]
        c_items = [f for f in cur_findings if pack_for_rule(f.rule_id) == pack_id]
        b_evals = baseline.check_evaluations if baseline.check_evaluations else None
        c_evals = current.check_evaluations if current.check_evaluations else None
        b_ps = calculate_pack_score(pack_id, b_items, check_evaluations=b_evals)
        c_ps = calculate_pack_score(pack_id, c_items, check_evaluations=c_evals)
        base_pack_scores.append(b_ps)
        cur_pack_scores.append(c_ps)
        pack_deltas.append(
            PackScoreDelta(
                pack_id=b_ps.pack_id,
                pack_name=b_ps.pack_name,
                weight=b_ps.weight,
                baseline_score=b_ps.score,
                baseline_grade=b_ps.grade,
                baseline_finding_count=b_ps.finding_count,
                current_score=c_ps.score,
                current_grade=c_ps.grade,
                current_finding_count=c_ps.finding_count,
                score_delta=c_ps.score - b_ps.score,
            )
        )

    baseline_score = calculate_composite_score(base_pack_scores)
    current_score = calculate_composite_score(cur_pack_scores)
    baseline_grade, baseline_posture, _ = grade_for_score(baseline_score)
    current_grade, current_posture, _ = grade_for_score(current_score)

    _, baseline_cat_scores = calculate_nhi_category_scores(
        [f for f in base_findings if pack_for_rule(f.rule_id) == "nhi"]
    )
    _, current_cat_scores = calculate_nhi_category_scores(
        [f for f in cur_findings if pack_for_rule(f.rule_id) == "nhi"]
    )

    baseline_map: dict[tuple[str, str, str], AuditFinding] = {
        finding_fingerprint(f): f for f in base_findings
    }
    current_map: dict[tuple[str, str, str], AuditFinding] = {
        finding_fingerprint(f): f for f in cur_findings
    }

    remediated = _sort_findings([f for key, f in baseline_map.items() if key not in current_map])
    new = _sort_findings([f for key, f in current_map.items() if key not in baseline_map])
    persistent = _sort_findings([f for key, f in current_map.items() if key in baseline_map])

    score_delta = current_score - baseline_score
    delta_summary = format_score_delta(
        baseline_score,
        baseline_grade,
        current_score,
        current_grade,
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
        compared_packs=compared_packs,
        baseline_risk_score=baseline_score,
        baseline_grade=baseline_grade,
        baseline_posture_rating=baseline_posture,
        current_risk_score=current_score,
        current_grade=current_grade,
        current_posture_rating=current_posture,
        score_delta=score_delta,
        score_delta_summary=delta_summary,
        baseline_total_findings=len(base_findings),
        current_total_findings=len(cur_findings),
        remediated_count=len(remediated),
        new_count=len(new),
        persistent_count=len(persistent),
        baseline_severity_counts=_severity_counts(base_findings),
        current_severity_counts=_severity_counts(cur_findings),
        remediated_severity_counts=_severity_counts(remediated),
        new_severity_counts=_severity_counts(new),
        persistent_severity_counts=_severity_counts(persistent),
        baseline_category_scores=baseline_cat_scores,
        current_category_scores=current_cat_scores,
        pack_deltas=tuple(pack_deltas),
        remediated_findings=remediated,
        new_findings=new,
        persistent_findings=persistent,
    )
