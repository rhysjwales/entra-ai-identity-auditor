"""Unit tests for deterministic 0 to 100 Tenant Risk Score and grade bands."""

import pytest

from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.engine.scoring import calculate_risk_summary, grade_for_score
from entra_ai_audit.models.enums import PrincipalType, RiskCategory, Severity
from entra_ai_audit.models.findings import AuditFinding
from entra_ai_audit.models.snapshot import TenantSnapshot


def _dummy_finding(
    idx: int,
    severity: Severity,
    category: RiskCategory,
) -> AuditFinding:
    return AuditFinding(
        finding_id=f"FND-TEST-{idx:012d}",
        rule_id="NHI-001",
        title="Test Finding",
        severity=severity,
        category=category,
        subject_id=f"sub-{idx}",
        subject_name=f"Subject {idx}",
        subject_type=PrincipalType.SERVICE_PRINCIPAL,
        summary="Test summary.",
        remediation_id="REM-001",
    )


def test_empty_findings_score_zero_grade_a() -> None:
    summary = calculate_risk_summary([])
    assert summary.risk_score == 0
    assert summary.grade == "A"
    assert summary.total_findings == 0
    assert all(c.capped_score == 0 for c in summary.category_scores)


def test_category_caps_enforced_strictly() -> None:
    # 5 critical findings in Agent & Delegation = 90 raw -> capped at 35
    findings = [
        _dummy_finding(i, Severity.CRITICAL, RiskCategory.AGENT_DELEGATION) for i in range(5)
    ]
    summary = calculate_risk_summary(findings)
    assert summary.risk_score == 35
    assert summary.grade == "B"
    agent_cat = next(
        c for c in summary.category_scores if c.category == RiskCategory.AGENT_DELEGATION
    )
    assert agent_cat.raw_score == 90
    assert agent_cat.capped_score == 35
    assert agent_cat.cap == 35


@pytest.mark.parametrize(
    ("score", "expected_grade"),
    [
        (0, "A"),
        (15, "A"),
        (16, "B"),
        (35, "B"),
        (36, "C"),
        (60, "C"),
        (61, "D"),
        (80, "D"),
        (81, "F"),
        (98, "F"),
        (100, "F"),
    ],
)
def test_grade_band_boundaries(score: int, expected_grade: str) -> None:
    grade, _posture, _window = grade_for_score(score)
    assert grade == expected_grade


def test_demo_snapshot_scores_97_all_packs_and_98_nhi_only(demo_snapshot: TenantSnapshot) -> None:
    report_all = run_audit(demo_snapshot, packs="all")
    assert report_all.risk_summary.risk_score == 97
    assert report_all.risk_summary.v1_nhi_score == 98
    assert report_all.risk_summary.grade == "F"

    report_nhi = run_audit(demo_snapshot, packs="nhi")
    assert report_nhi.risk_summary.risk_score == 98
    assert report_nhi.risk_summary.v1_nhi_score == 98
    assert report_nhi.risk_summary.grade == "F"
