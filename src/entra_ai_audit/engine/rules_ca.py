"""Deterministic Conditional Access & Auth Hygiene pack rules (CA-001 to CA-003)."""

import hashlib
from typing import Any

from entra_ai_audit.engine.catalogue import is_privileged_directory_role, is_tier0
from entra_ai_audit.engine.packs import CA_RULES
from entra_ai_audit.mappings import get_control_mappings
from entra_ai_audit.models.entities import ConditionalAccessPolicy
from entra_ai_audit.models.enums import (
    CheckStatus,
    ConditionalAccessState,
    ConsentType,
    NotEvaluatedReason,
    PrincipalType,
    RiskCategory,
    Severity,
)
from entra_ai_audit.models.findings import AuditFinding, CheckEvaluation
from entra_ai_audit.models.snapshot import TenantSnapshot

PHISHING_RESISTANT_METHODS: frozenset[str] = frozenset(
    {
        "fido2",
        "passkey",
        "passkeydevicebound",
        "windowshelloforbusiness",
        "x509certificatemultifactor",
        "certificatebasedauth",
        "cba",
    }
)

PHISHABLE_METHODS: frozenset[str] = frozenset(
    {
        "sms",
        "voice",
        "alternatephone",
        "phone",
        "email",
        "emailotp",
    }
)

_UNAVAILABLE_STATES: frozenset[str] = frozenset(
    {
        "telemetry_unavailable",
        "unavailable",
        "licence_required",
        "permission_missing",
        "forbidden_permission",
    }
)

_GUEST_TOKENS: frozenset[str] = frozenset(
    {
        "guestsorexternalusers",
        "allguests",
        "guests",
    }
)


def _make_finding_id(rule_id: str, subject_id: str, discriminator: str = "") -> str:
    raw = f"{rule_id}|{subject_id}|{discriminator}".encode()
    digest = hashlib.sha256(raw).hexdigest()[:12]
    return f"FND-{rule_id}-{digest}"


def _build_finding(
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    subject_id: str,
    subject_name: str,
    subject_type: PrincipalType,
    summary: str,
    remediation_id: str,
    evidence: dict[str, Any],
    discriminator: str = "",
) -> AuditFinding:
    return AuditFinding(
        finding_id=_make_finding_id(rule_id, subject_id, discriminator=discriminator),
        rule_id=rule_id,
        title=title,
        severity=severity,
        category=RiskCategory.CONDITIONAL_ACCESS_AUTH,
        subject_id=subject_id,
        subject_name=subject_name,
        subject_type=subject_type,
        summary=summary,
        control_mappings=get_control_mappings(rule_id),
        remediation_id=remediation_id,
        evidence=evidence,
    )


def _workload_ca_not_evaluated_reason(
    snapshot: TenantSnapshot,
) -> tuple[NotEvaluatedReason, str] | None:
    meta = snapshot.metadata
    col = meta.collection_status
    ca_status = col.get("conditional_access_policies", "")

    if (
        meta.workload_id_premium_enabled is False
        or (meta.workload_id_premium_enabled is None and meta.entra_p2_enabled is False)
        or ca_status == "licence_required"
    ):
        return (
            NotEvaluatedReason.LICENCE_REQUIRED,
            "Requires Microsoft Entra Workload ID Premium licence to evaluate "
            "Workload Identity Conditional Access policies.",
        )
    if ca_status in {"permission_missing", "forbidden_permission"}:
        return (
            NotEvaluatedReason.PERMISSION_MISSING,
            "Required read-only permission (Policy.Read.All) was missing.",
        )
    if ca_status in {"telemetry_unavailable", "unavailable"}:
        return (
            NotEvaluatedReason.TELEMETRY_UNAVAILABLE,
            "Conditional Access policy endpoint was unavailable during snapshot collection.",
        )
    if ca_status == "pack_disabled":
        return (
            NotEvaluatedReason.PACK_DISABLED,
            "Conditional Access hygiene pack is disabled in snapshot metadata.",
        )
    return None


def has_ca_data(snapshot: TenantSnapshot) -> bool:
    """Return True if the snapshot contains Conditional Access or auth method telemetry."""
    meta = snapshot.metadata
    col = meta.collection_status
    return (
        bool(snapshot.conditional_access_policies)
        or bool(snapshot.auth_methods)
        or meta.security_defaults_enabled is not None
        or col.get("conditional_access_policies") == "collected"
        or col.get("auth_methods") == "collected"
    )


def _is_all(values: tuple[str, ...]) -> bool:
    return any(v.lower() in {"all", "allusers", "allapps", "allserviceprincipals"} for v in values)


def _blocks_legacy_auth(policy: ConditionalAccessPolicy) -> bool:
    if policy.state != ConditionalAccessState.ENABLED:
        return False
    if not _is_all(policy.include_users) or not _is_all(policy.include_applications):
        return False
    controls = {c.lower() for c in policy.grant_controls}
    if "block" not in controls:
        return False
    client_apps = {c.lower() for c in policy.client_app_types}
    return (
        {"exchangeactivesync", "other"}.issubset(client_apps)
        or "all" in client_apps
        or "legacy" in client_apps
    )


def _enforces_baseline_mfa(policy: ConditionalAccessPolicy) -> bool:
    if policy.state != ConditionalAccessState.ENABLED:
        return False
    if not _is_all(policy.include_users) or not _is_all(policy.include_applications):
        return False
    controls = {c.lower() for c in policy.grant_controls}
    return "mfa" in controls or bool((policy.authentication_strength or "").strip())


def _is_mfa_or_block_policy(policy: ConditionalAccessPolicy) -> bool:
    controls = {c.lower() for c in policy.grant_controls}
    return (
        "mfa" in controls
        or "block" in controls
        or bool((policy.authentication_strength or "").strip())
    )


def evaluate_ca_pack(
    snapshot: TenantSnapshot,
    *,
    explicit_pack_request: bool = False,
) -> tuple[list[AuditFinding], list[CheckEvaluation]]:
    """Evaluate CA-001 through CA-003 against a TenantSnapshot."""
    meta = snapshot.metadata
    workload_gap = _workload_ca_not_evaluated_reason(snapshot)
    data_present = has_ca_data(snapshot)
    rule_titles = dict(CA_RULES)

    # On v1 snapshots without CA data, still emit explicit licence/permission gap for CA-003
    if not data_present and not explicit_pack_request:
        if workload_gap is not None:
            reason, detail = workload_gap
            return [], [
                CheckEvaluation(
                    rule_id="CA-003",
                    title=rule_titles["CA-003"],
                    status=CheckStatus.NOT_EVALUATED,
                    reason=reason,
                    detail=detail,
                )
            ]
        return [], []

    findings: list[AuditFinding] = []
    evaluations: list[CheckEvaluation] = []
    enabled_policies = [
        p for p in snapshot.conditional_access_policies if p.state == ConditionalAccessState.ENABLED
    ]

    # ------------------------------------------------------------------
    # CA-001: Legacy auth block & baseline MFA Conditional Access
    # ------------------------------------------------------------------
    if meta.security_defaults_enabled is True and not snapshot.conditional_access_policies:
        evaluations.append(
            CheckEvaluation(
                rule_id="CA-001",
                title=rule_titles["CA-001"],
                status=CheckStatus.PASSED,
                finding_count=0,
                detail=(
                    "Microsoft Entra Security Defaults are enabled with no Conditional Access "
                    "policies configured; baseline MFA and legacy authentication blocking are "
                    "enforced by Security Defaults."
                ),
            )
        )
    else:
        legacy_blocked = any(_blocks_legacy_auth(p) for p in enabled_policies)
        baseline_mfa = any(_enforces_baseline_mfa(p) for p in enabled_policies)
        gaps: list[str] = []
        if not legacy_blocked:
            gaps.append(
                "no enabled Conditional Access policy blocks legacy authentication protocols "
                "(exchangeActiveSync and other)"
            )
        if not baseline_mfa:
            gaps.append(
                "no enabled baseline Conditional Access policy enforces MFA across all users "
                "and cloud applications"
            )

        if gaps:
            findings.append(
                _build_finding(
                    rule_id="CA-001",
                    title=rule_titles["CA-001"],
                    severity=Severity.CRITICAL,
                    subject_id=meta.tenant_id,
                    subject_name=meta.tenant_display_name,
                    subject_type=PrincipalType.CONDITIONAL_ACCESS_POLICY,
                    summary=(
                        f"Tenant {meta.tenant_display_name} has Conditional Access baseline "
                        f"coverage gap(s): {'; '.join(gaps)}."
                    ),
                    remediation_id="REM-CA-001",
                    evidence={
                        "gaps": gaps,
                        "legacy_auth_blocked": legacy_blocked,
                        "baseline_mfa_enforced": baseline_mfa,
                        "security_defaults_enabled": meta.security_defaults_enabled,
                        "total_policies": len(snapshot.conditional_access_policies),
                        "enabled_policies": len(enabled_policies),
                    },
                )
            )
        ca001_count = sum(1 for f in findings if f.rule_id == "CA-001")
        evaluations.append(
            CheckEvaluation(
                rule_id="CA-001",
                title=rule_titles["CA-001"],
                status=CheckStatus.TRIGGERED if ca001_count > 0 else CheckStatus.PASSED,
                finding_count=ca001_count,
            )
        )

    # ------------------------------------------------------------------
    # CA-002: Privileged users relying on phishable MFA (SMS / voice)
    # ------------------------------------------------------------------
    user_by_id = {u.id: u for u in snapshot.users}
    privileged_user_ids: set[str] = {
        u.id for u in snapshot.users if u.account_enabled and u.is_privileged
    }
    for ra in snapshot.role_assignments:
        if is_privileged_directory_role(ra.role_name):
            user_obj = user_by_id.get(ra.principal_id)
            if user_obj is None or user_obj.account_enabled:
                privileged_user_ids.add(ra.principal_id)

    for summary in sorted(snapshot.auth_methods, key=lambda s: s.user_id):
        user_obj = user_by_id.get(summary.user_id)
        if user_obj is not None and not user_obj.account_enabled:
            continue
        is_priv = summary.is_privileged or summary.user_id in privileged_user_ids
        if not is_priv:
            continue

        methods_lower = {m.lower() for m in summary.methods_registered}
        has_pr = bool(methods_lower & PHISHING_RESISTANT_METHODS) or (
            user_obj is not None and user_obj.fido2_registered
        )
        phishable = sorted(m for m in summary.methods_registered if m.lower() in PHISHABLE_METHODS)
        default_lower = (summary.default_method or "").lower()
        default_is_phishable = default_lower in PHISHABLE_METHODS

        if (not has_pr and phishable) or default_is_phishable:
            display_name = (
                summary.display_name
                or (user_obj.display_name if user_obj is not None else "")
                or summary.user_id
            )
            upn = (
                summary.user_principal_name
                or (user_obj.user_principal_name if user_obj is not None else "")
            )
            reason_text = (
                f"uses phishable default method '{summary.default_method}'"
                if default_is_phishable
                else f"relies on phishable MFA ({', '.join(phishable)}) without phishing-resistant MFA"
            )
            findings.append(
                _build_finding(
                    rule_id="CA-002",
                    title=rule_titles["CA-002"],
                    severity=Severity.HIGH,
                    subject_id=summary.user_id,
                    subject_name=display_name,
                    subject_type=PrincipalType.HUMAN_USER,
                    summary=(
                        f"Privileged user {display_name} ({upn or summary.user_id}) {reason_text}, "
                        "failing UK Cyber Essentials v3.3 phishing-resistant access expectations."
                    ),
                    remediation_id="REM-CA-002",
                    evidence={
                        "user_principal_name": upn,
                        "methods_registered": list(summary.methods_registered),
                        "phishable_methods": phishable,
                        "default_method": summary.default_method,
                        "has_phishing_resistant_mfa": has_pr,
                    },
                )
            )

    ca002_count = sum(1 for f in findings if f.rule_id == "CA-002")
    evaluations.append(
        CheckEvaluation(
            rule_id="CA-002",
            title=rule_titles["CA-002"],
            status=CheckStatus.TRIGGERED if ca002_count > 0 else CheckStatus.PASSED,
            finding_count=ca002_count,
        )
    )

    # ------------------------------------------------------------------
    # CA-003: Missing Workload Identity CA & overbroad CA exclusions
    # ------------------------------------------------------------------
    break_glass_ids: set[str] = {u.id for u in snapshot.users if u.is_break_glass}
    for ra in snapshot.role_assignments:
        if ra.is_break_glass:
            break_glass_ids.add(ra.principal_id)

    guest_user_ids: set[str] = {
        u.id for u in snapshot.users if u.user_type.lower() == "guest"
    }

    # Part A: Overbroad CA exclusions (does not require Workload ID Premium)
    for policy in sorted(enabled_policies, key=lambda p: p.id):
        if not _is_mfa_or_block_policy(policy):
            continue
        non_bg_users = sorted(
            uid
            for uid in policy.exclude_users
            if uid not in break_glass_ids and uid.lower() not in _GUEST_TOKENS
        )
        excluded_groups = sorted(
            gid for gid in policy.exclude_groups if gid.lower() not in _GUEST_TOKENS
        )
        excludes_guests = (
            any(u.lower() in _GUEST_TOKENS for u in policy.exclude_users)
            or any(g.lower() in _GUEST_TOKENS for g in policy.exclude_groups)
            or any(u in guest_user_ids for u in policy.exclude_users)
        )

        reasons: list[str] = []
        if excluded_groups:
            reasons.append(f"excludes {len(excluded_groups)} security group(s)")
        if excludes_guests:
            reasons.append("excludes external/guest users")
        if len(non_bg_users) > 2:
            reasons.append(f"excludes {len(non_bg_users)} non-break-glass user accounts")

        if not reasons:
            continue

        findings.append(
            _build_finding(
                rule_id="CA-003",
                title=rule_titles["CA-003"],
                severity=Severity.HIGH,
                subject_id=policy.id,
                subject_name=policy.display_name,
                subject_type=PrincipalType.CONDITIONAL_ACCESS_POLICY,
                summary=(
                    f"Conditional Access policy '{policy.display_name}' has overbroad "
                    f"exclusion(s): {'; '.join(reasons)}."
                ),
                remediation_id="REM-CA-003",
                discriminator="overbroad-exclusions",
                evidence={
                    "check_type": "overbroad_ca_exclusions",
                    "policy_id": policy.id,
                    "policy_state": policy.state.value,
                    "excluded_groups": excluded_groups,
                    "non_break_glass_excluded_users": non_bg_users,
                    "excludes_guests": excludes_guests,
                    "reasons": reasons,
                },
            )
        )

    # Part B: Workload Identity Conditional Access (licence-aware)
    workload_not_evaluated = workload_gap is not None
    if not workload_not_evaluated:
        high_priv_sp_ids: set[str] = set()
        sp_names: dict[str, str] = {}
        for sp in snapshot.service_principals:
            if sp.account_enabled and not sp.is_resource_api:
                sp_names[sp.id] = sp.display_name
        for bp in snapshot.agent_blueprints:
            if bp.account_enabled:
                sp_names[bp.id] = bp.display_name

        for assignment in snapshot.app_role_assignments:
            if assignment.principal_id in sp_names and is_tier0(assignment.app_role_value):
                high_priv_sp_ids.add(assignment.principal_id)
        for grant in snapshot.oauth2_permission_grants:
            if (
                grant.client_id in sp_names
                and grant.consent_type == ConsentType.ALL_PRINCIPALS
                and any(is_tier0(s) for s in grant.scopes)
            ):
                high_priv_sp_ids.add(grant.client_id)

        workload_policies = [p for p in enabled_policies if p.targets_workload_identities]
        uncovered_ids: list[str] = []
        for sp_id in sorted(high_priv_sp_ids):
            covered = any(
                (
                    _is_all(p.include_service_principals)
                    or sp_id in p.include_service_principals
                )
                and sp_id not in p.exclude_service_principals
                for p in workload_policies
            )
            if not covered:
                uncovered_ids.append(sp_id)

        if uncovered_ids:
            uncovered_names = [sp_names[sid] for sid in uncovered_ids]
            findings.append(
                _build_finding(
                    rule_id="CA-003",
                    title=rule_titles["CA-003"],
                    severity=Severity.HIGH,
                    subject_id=meta.tenant_id,
                    subject_name=f"{meta.tenant_display_name} (Workload Identities)",
                    subject_type=PrincipalType.CONDITIONAL_ACCESS_POLICY,
                    summary=(
                        f"{len(uncovered_ids)} high-privilege workload identity principal(s) "
                        f"({', '.join(uncovered_names[:4])}) lack enabled Workload Identity "
                        "Conditional Access protection."
                    ),
                    remediation_id="REM-CA-003",
                    discriminator="missing-workload-ca",
                    evidence={
                        "check_type": "missing_workload_identity_ca",
                        "uncovered_service_principal_ids": uncovered_ids,
                        "uncovered_service_principal_names": uncovered_names,
                        "enabled_workload_ca_policies": len(workload_policies),
                    },
                )
            )

    ca003_count = sum(1 for f in findings if f.rule_id == "CA-003")
    if ca003_count > 0:
        extra_note = (
            f" Workload Identity CA sub-check skipped ({workload_gap[0].value}): {workload_gap[1]}"
            if workload_gap is not None
            else ""
        )
        evaluations.append(
            CheckEvaluation(
                rule_id="CA-003",
                title=rule_titles["CA-003"],
                status=CheckStatus.TRIGGERED,
                finding_count=ca003_count,
                detail=extra_note.strip(),
            )
        )
    elif workload_gap is not None:
        reason, detail = workload_gap
        evaluations.append(
            CheckEvaluation(
                rule_id="CA-003",
                title=rule_titles["CA-003"],
                status=CheckStatus.NOT_EVALUATED,
                reason=reason,
                detail=detail,
            )
        )
    else:
        evaluations.append(
            CheckEvaluation(
                rule_id="CA-003",
                title=rule_titles["CA-003"],
                status=CheckStatus.PASSED,
                finding_count=0,
            )
        )

    return findings, evaluations
