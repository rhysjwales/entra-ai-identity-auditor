"""Deterministic bounded 0 to 100 per-pack and composite Tenant Risk Score calculator."""

import math
from collections import defaultdict
from collections.abc import Sequence

from entra_ai_audit.engine.packs import PACK_ORDER, PACK_REGISTRY, pack_for_rule
from entra_ai_audit.models.enums import CheckStatus, RiskCategory, Severity
from entra_ai_audit.models.findings import (
    AuditFinding,
    CategoryScore,
    CheckEvaluation,
    PackScore,
    TenantRiskSummary,
)

SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 18,
    Severity.HIGH: 10,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
}

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}

# Diminishing-returns calibration for non-NHI modular hygiene packs (0 to 100 per pack).
# A single noisy rule cannot saturate the entire pack because each rule is individually capped.
PACK_RULE_BASE_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 22,
    Severity.MEDIUM: 12,
    Severity.LOW: 5,
}

PACK_RULE_CAPS: dict[Severity, int] = {
    Severity.CRITICAL: 45,
    Severity.HIGH: 35,
    Severity.MEDIUM: 22,
    Severity.LOW: 10,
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
        "Prioritise high-severity identity, group, and access remediation within 14 days.",
    ),
    (
        80,
        "D",
        "High Risk",
        "Immediate IAM review; revoke risky consents, standing privileges, and weak access within 7 days.",
    ),
    (
        100,
        "F",
        "Critical Risk",
        "Urgent containment; break transitive escalation chains and lock down privileged access immediately.",
    ),
)


def grade_for_score(score: int) -> tuple[str, str, str]:
    """Return (grade, posture_rating, recommended_action_window) for a 0 to 100 score."""
    clamped = max(0, min(100, score))
    for upper_bound, grade, posture, window in GRADE_BANDS:
        if clamped <= upper_bound:
            return grade, posture, window
    return GRADE_BANDS[-1][1:]


def _empty_severity_counts() -> dict[str, int]:
    return {
        Severity.CRITICAL.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
    }


def calculate_nhi_category_scores(
    findings: Sequence[AuditFinding],
) -> tuple[int, tuple[CategoryScore, ...]]:
    """Compute the v1-compatible NHI capped category scores (0 to 100)."""
    raw_by_category: dict[RiskCategory, int] = {cat: 0 for cat in CATEGORY_ORDER}
    count_by_category: dict[RiskCategory, int] = {cat: 0 for cat in CATEGORY_ORDER}

    for finding in findings:
        if finding.category in raw_by_category:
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
    return min(100, total_score), tuple(category_scores)


def calculate_diminishing_pack_score(pack_findings: Sequence[AuditFinding]) -> int:
    """Compute a capped 0 to 100 score for a pack using per-rule diminishing returns."""
    if not pack_findings:
        return 0

    by_rule: dict[str, list[AuditFinding]] = defaultdict(list)
    for finding in pack_findings:
        by_rule[finding.rule_id].append(finding)

    total = 0
    for rule_id in sorted(by_rule):
        rule_items = by_rule[rule_id]
        highest_sev = min((item.severity for item in rule_items), key=lambda s: _SEVERITY_RANK[s])
        base = PACK_RULE_BASE_WEIGHTS[highest_sev]
        cap = PACK_RULE_CAPS[highest_sev]
        raw_pts = base * (1.0 + 0.5 * math.log2(len(rule_items)))
        total += min(cap, round(raw_pts))

    return max(0, min(100, total))


def calculate_pack_score(
    pack_id: str,
    pack_findings: Sequence[AuditFinding],
    check_evaluations: Sequence[CheckEvaluation] | None = None,
) -> PackScore:
    """Build a bounded 0 to 100 PackScore scorecard for a single hygiene pack."""
    pack_def = PACK_REGISTRY[pack_id]
    sev_counts = _empty_severity_counts()
    for finding in pack_findings:
        sev_counts[finding.severity.value] += 1

    if pack_id == "nhi":
        score, _cats = calculate_nhi_category_scores(pack_findings)
    else:
        score = calculate_diminishing_pack_score(pack_findings)

    total_rules = len(pack_def.rules)
    if check_evaluations is None:
        rules_evaluated = total_rules
        rules_not_evaluated = 0
    else:
        pack_rule_set = set(pack_def.rule_ids)
        evals = [c for c in check_evaluations if c.rule_id in pack_rule_set]
        rules_evaluated = sum(
            1 for c in evals if c.status in (CheckStatus.TRIGGERED, CheckStatus.PASSED)
        )
        rules_not_evaluated = sum(1 for c in evals if c.status == CheckStatus.NOT_EVALUATED)

    coverage_pct = round((rules_evaluated / total_rules) * 100) if total_rules > 0 else 0
    grade, _posture, _window = grade_for_score(score)

    return PackScore(
        pack_id=pack_def.id,
        pack_name=pack_def.name,
        score=score,
        grade=grade,
        weight=pack_def.weight,
        finding_count=len(pack_findings),
        severity_counts=sev_counts,
        rules_evaluated=rules_evaluated,
        rules_not_evaluated=rules_not_evaluated,
        total_rules=total_rules,
        coverage_pct=coverage_pct,
    )


def calculate_composite_score(pack_scores: Sequence[PackScore]) -> int:
    """Compute weighted average 0 to 100 score over packs with at least one evaluated rule."""
    evaluated = [ps for ps in pack_scores if ps.rules_evaluated > 0]
    if not evaluated:
        return 0
    if len(evaluated) == 1:
        return evaluated[0].score
    total_weight = sum(ps.weight for ps in evaluated)
    if total_weight <= 0.0:
        return 0
    weighted = sum(ps.weight * ps.score for ps in evaluated) / total_weight
    return max(0, min(100, round(weighted)))


def calculate_risk_summary(
    findings: Sequence[AuditFinding],
    *,
    check_evaluations: Sequence[CheckEvaluation] | None = None,
    enabled_packs: Sequence[str] | None = None,
) -> TenantRiskSummary:
    """Compute deterministic bounded per-pack scorecards and composite 0 to 100 risk score."""
    severity_counts = _empty_severity_counts()
    findings_by_pack: dict[str, list[AuditFinding]] = defaultdict(list)

    for finding in findings:
        severity_counts[finding.severity.value] += 1
        findings_by_pack[pack_for_rule(finding.rule_id)].append(finding)

    # Determine which packs to include in pack_scores
    if enabled_packs is not None:
        selected_set = set(enabled_packs)
        active_packs = tuple(p for p in PACK_ORDER if p in selected_set)
    elif check_evaluations is not None:
        seen_packs = {pack_for_rule(c.rule_id) for c in check_evaluations}
        active_packs = tuple(p for p in PACK_ORDER if p in seen_packs) or ("nhi",)
    else:
        seen_packs = set(findings_by_pack.keys())
        seen_packs.add("nhi")
        active_packs = tuple(p for p in PACK_ORDER if p in seen_packs)

    nhi_score_v1, category_scores = calculate_nhi_category_scores(findings_by_pack.get("nhi", ()))

    pack_scores: list[PackScore] = []
    for pack_id in active_packs:
        ps = calculate_pack_score(
            pack_id,
            findings_by_pack.get(pack_id, ()),
            check_evaluations=check_evaluations,
        )
        # Only include packs that were actually evaluated (or had explicit check evaluations)
        if ps.rules_evaluated > 0 or ps.rules_not_evaluated > 0:
            pack_scores.append(ps)

    evaluated_pack_scores = [ps for ps in pack_scores if ps.rules_evaluated > 0]
    evaluated_pack_ids = tuple(ps.pack_id for ps in evaluated_pack_scores)

    total_score = calculate_composite_score(evaluated_pack_scores)
    v1_nhi_score = nhi_score_v1 if "nhi" in evaluated_pack_ids else None

    rules_evaluated = sum(ps.rules_evaluated for ps in pack_scores)
    rules_total = sum(ps.total_rules for ps in pack_scores)
    rule_coverage_pct = round((rules_evaluated / rules_total) * 100) if rules_total > 0 else 100

    grade, posture, action_window = grade_for_score(total_score)

    return TenantRiskSummary(
        risk_score=total_score,
        grade=grade,
        posture_rating=posture,
        recommended_action_window=action_window,
        total_findings=len(findings),
        severity_counts=severity_counts,
        category_scores=category_scores,
        v1_nhi_score=v1_nhi_score,
        pack_scores=tuple(pack_scores),
        evaluated_packs=evaluated_pack_ids,
        rules_evaluated=rules_evaluated,
        rules_total=rules_total,
        rule_coverage_pct=rule_coverage_pct,
    )
