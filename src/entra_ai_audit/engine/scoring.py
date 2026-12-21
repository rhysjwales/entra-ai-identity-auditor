"""Deterministic 0 to 100 Tenant Risk Score calculator and grade bands."""

from collections.abc import Sequence

from entra_ai_audit.models.enums import RiskCategory, Severity
from entra_ai_audit.models.findings import AuditFinding, CategoryScore, TenantRiskSummary

SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 18,
    Severity.HIGH: 10,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
}

CATEGORY_CAPS: dict[RiskCategory, int] = {
    RiskCategory.AGENT_DELEGATION: 35,
    RiskCategory.PRIVILEGE_CONSENT: 30,
    RiskCategory.LIFECYCLE_OWNERSHIP: 20,
    RiskCategory.CREDENTIAL_HYGIENE: 15,
}

CATEGORY_ORDER: tuple[RiskCategory, ...] = (
    RiskCategory.AGENT_DELEGATION,
    RiskCategory.PRIVILEGE_CONSENT,
    RiskCategory.LIFECYCLE_OWNERSHIP,
    RiskCategory.CREDENTIAL_HYGIENE,
)

GRADE_BANDS: tuple[tuple[int, str, str, str], ...] = (
    (
        15,
        "A",
        "Low Risk",
        "Maintain routine monthly reviews and credential rotation.",
    ),
    (
        35,
        "B",
        "Moderate Risk",
        "Schedule remediation within standard 30-day sprint cycle.",
    ),
    (
        60,
        "C",
        "Elevated Risk",
        "Prioritise high-severity NHI and consent remediation within 14 days.",
    ),
    (
        80,
        "D",
        "High Risk",
        "Immediate IAM review; revoke risky consents and orphan privileges within 7 days.",
    ),
    (
        100,
        "F",
        "Critical Risk",
        "Urgent containment; break transitive agent escalation chains immediately.",
    ),
)


def grade_for_score(score: int) -> tuple[str, str, str]:
    """Return (grade, posture_rating, recommended_action_window) for a 0 to 100 score."""
    clamped = max(0, min(100, score))
    for upper_bound, grade, posture, window in GRADE_BANDS:
        if clamped <= upper_bound:
            return grade, posture, window
    return GRADE_BANDS[-1][1:]


def calculate_risk_summary(findings: Sequence[AuditFinding]) -> TenantRiskSummary:
    """Compute the deterministic 0 to 100 risk score, category caps, and severity counts."""
    severity_counts: dict[str, int] = {
        Severity.CRITICAL.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
    }
    raw_by_category: dict[RiskCategory, int] = {cat: 0 for cat in CATEGORY_ORDER}
    count_by_category: dict[RiskCategory, int] = {cat: 0 for cat in CATEGORY_ORDER}

    for finding in findings:
        severity_counts[finding.severity.value] += 1
        raw_by_category[finding.category] += SEVERITY_WEIGHTS[finding.severity]
        count_by_category[finding.category] += 1

    category_scores: list[CategoryScore] = []
    total_score = 0
    for cat in CATEGORY_ORDER:
        cap = CATEGORY_CAPS[cat]
        raw = raw_by_category[cat]
        capped = min(cap, raw)
        total_score += capped
        category_scores.append(
            CategoryScore(
                category=cat,
                raw_score=raw,
                capped_score=capped,
                cap=cap,
                finding_count=count_by_category[cat],
            )
        )

    grade, posture, action_window = grade_for_score(total_score)

    return TenantRiskSummary(
        risk_score=total_score,
        grade=grade,
        posture_rating=posture,
        recommended_action_window=action_window,
        total_findings=len(findings),
        severity_counts=severity_counts,
        category_scores=tuple(category_scores),
    )
