"""Deterministic Privileged Identity Management (PIM) pack rules (PIM-001 to PIM-003)."""

import hashlib
from collections import defaultdict
from typing import Any

from entra_ai_audit.engine.catalogue import (
    STANDING_RESTRICTED_ROLES,
    is_privileged_directory_role,
    is_standing_restricted_role,
)
from entra_ai_audit.engine.packs import PIM_RULES
from entra_ai_audit.mappings import get_control_mappings
from entra_ai_audit.models.entities import DirectoryRoleAssignment, HumanUser
from entra_ai_audit.models.enums import (
    CheckStatus,
    EdgeType,
    NotEvaluatedReason,
    PrincipalType,
    RiskCategory,
    RoleAssignmentKind,
    Severity,
)
from entra_ai_audit.models.findings import AuditFinding, CheckEvaluation
from entra_ai_audit.models.permissions import PermissionEdge
from entra_ai_audit.models.snapshot import TenantSnapshot

_PHISHING_RESISTANT_METHODS: frozenset[str] = frozenset(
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

_UNAVAILABLE_STATES: frozenset[str] = frozenset(
    {
        "telemetry_unavailable",
        "unavailable",
        "licence_required",
        "permission_missing",
        "forbidden_permission",
    }
)

GLOBAL_ADMIN_ROLE = "Global Administrator"
GLOBAL_ADMIN_MIN = 2
GLOBAL_ADMIN_MAX = 4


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
    attack_path: tuple[str, ...] = (),
    attack_edges: tuple[PermissionEdge, ...] = (),
    discriminator: str = "",
) -> AuditFinding:
    return AuditFinding(
        finding_id=_make_finding_id(rule_id, subject_id, discriminator=discriminator),
        rule_id=rule_id,
        title=title,
        severity=severity,
        category=RiskCategory.PRIVILEGED_ACCESS_PIM,
        subject_id=subject_id,
        subject_name=subject_name,
        subject_type=subject_type,
        summary=summary,
        attack_path=attack_path,
        attack_edges=attack_edges,
        control_mappings=get_control_mappings(rule_id),
        remediation_id=remediation_id,
        evidence=evidence,
    )


def _pim002_not_evaluated_reason(snapshot: TenantSnapshot) -> tuple[NotEvaluatedReason, str] | None:
    meta = snapshot.metadata
    col = meta.collection_status
    policy_status = col.get("role_policies") or col.get("pim_policies") or ""

    if meta.entra_p2_enabled is False or policy_status == "licence_required":
        return (
            NotEvaluatedReason.LICENCE_REQUIRED,
            "Requires Microsoft Entra ID P2 licence to evaluate PIM role activation "
            "and eligibility policies.",
        )
    if policy_status in {"permission_missing", "forbidden_permission"}:
        return (
            NotEvaluatedReason.PERMISSION_MISSING,
            "Required read-only permission (RoleManagement.Read.Directory or "
            "RoleManagementPolicy.Read.Directory) was missing.",
        )
    if policy_status in {"telemetry_unavailable", "unavailable"}:
        return (
            NotEvaluatedReason.TELEMETRY_UNAVAILABLE,
            "PIM role activation policy data was unavailable during snapshot collection.",
        )
    if policy_status == "pack_disabled":
        return (
            NotEvaluatedReason.PACK_DISABLED,
            "PIM activation policy check is disabled in snapshot metadata.",
        )
    return None


def has_pim_data(snapshot: TenantSnapshot) -> bool:
    """Return True if the snapshot contains PIM role assignment or policy data."""
    col = snapshot.metadata.collection_status
    return (
        bool(snapshot.role_assignments)
        or bool(snapshot.role_policies)
        or col.get("role_assignments") == "collected"
        or col.get("role_policies") == "collected"
        or any(u.is_break_glass for u in snapshot.users)
    )


def evaluate_pim_pack(
    snapshot: TenantSnapshot,
    *,
    explicit_pack_request: bool = False,
) -> tuple[list[AuditFinding], list[CheckEvaluation]]:
    """Evaluate PIM-001 through PIM-003 against a TenantSnapshot."""
    meta = snapshot.metadata
    col = meta.collection_status
    pim002_gap = _pim002_not_evaluated_reason(snapshot)
    data_present = has_pim_data(snapshot)

    # On v1 snapshots without PIM data, still emit explicit licence/permission gap for PIM-002
    if not data_present and not explicit_pack_request:
        if pim002_gap is not None:
            reason, detail = pim002_gap
            rule_title = dict(PIM_RULES)["PIM-002"]
            return [], [
                CheckEvaluation(
                    rule_id="PIM-002",
                    title=rule_title,
                    status=CheckStatus.NOT_EVALUATED,
                    reason=reason,
                    detail=detail,
                )
            ]
        return [], []

    user_by_id: dict[str, HumanUser] = {u.id: u for u in snapshot.users}
    name_index: dict[str, tuple[str, PrincipalType]] = {
        u.id: (u.display_name, PrincipalType.HUMAN_USER) for u in snapshot.users
    }
    for sp in snapshot.service_principals:
        name_index[sp.id] = (sp.display_name, PrincipalType.SERVICE_PRINCIPAL)
    for mi in snapshot.managed_identities:
        name_index[mi.id] = (mi.display_name, PrincipalType.MANAGED_IDENTITY)
    for bp in snapshot.agent_blueprints:
        name_index[bp.id] = (bp.display_name, PrincipalType.AGENT_BLUEPRINT)
    for grp in snapshot.groups:
        name_index[grp.id] = (grp.display_name, PrincipalType.SECURITY_GROUP)

    auth_by_user_id = {am.user_id: am for am in snapshot.auth_methods}

    break_glass_ids: set[str] = {u.id for u in snapshot.users if u.is_break_glass}
    for ra in snapshot.role_assignments:
        if ra.is_break_glass:
            break_glass_ids.add(ra.principal_id)

    findings: list[AuditFinding] = []
    evaluations: list[CheckEvaluation] = []
    rule_titles = dict(PIM_RULES)

    # ------------------------------------------------------------------
    # PIM-001: Standing permanent active privileged directory role assignment
    # ------------------------------------------------------------------
    standing_by_principal: dict[str, list[DirectoryRoleAssignment]] = defaultdict(list)
    for ra in sorted(snapshot.role_assignments, key=lambda r: (r.principal_id, r.role_name, r.id)):
        if ra.assignment_kind != RoleAssignmentKind.ACTIVE:
            continue
        if ra.end_date_time is not None:
            # Time-bound JIT activation rather than permanent standing access
            continue
        if not is_standing_restricted_role(ra.role_name):
            continue
        if ra.is_break_glass or ra.principal_id in break_glass_ids:
            continue
        standing_by_principal[ra.principal_id].append(ra)

    for principal_id in sorted(standing_by_principal):
        assignments = standing_by_principal[principal_id]
        subject_name, subject_type = name_index.get(
            principal_id, (principal_id, assignments[0].principal_type)
        )
        roles = sorted({a.role_name for a in assignments})
        edges = tuple(
            PermissionEdge(
                source_id=principal_id,
                source_name=subject_name,
                source_type=subject_type,
                target_id=f"role::{a.role_name}",
                target_name="Entra Directory Role",
                target_type=PrincipalType.DIRECTORY_ROLE,
                edge_type=EdgeType.HAS_DIRECTORY_ROLE,
                permission=a.role_name,
                is_privileged=True,
                evidence_ref=a.id,
            )
            for a in assignments
        )
        findings.append(
            _build_finding(
                rule_id="PIM-001",
                title=rule_titles["PIM-001"],
                severity=Severity.CRITICAL,
                subject_id=principal_id,
                subject_name=subject_name,
                subject_type=subject_type,
                summary=(
                    f"{subject_name} holds permanent standing active assignment(s) to "
                    f"privileged role(s) [{', '.join(roles)}] instead of just-in-time PIM "
                    "eligibility."
                ),
                remediation_id="REM-PIM-001",
                attack_path=(subject_name, f"Entra Directory Role ({', '.join(roles)})"),
                attack_edges=edges,
                evidence={
                    "standing_roles": roles,
                    "assignment_ids": [a.id for a in assignments],
                    "role_definition_ids": sorted(
                        {a.role_definition_id for a in assignments if a.role_definition_id}
                    ),
                    "assignment_kind": RoleAssignmentKind.ACTIVE.value,
                    "is_break_glass": False,
                },
            )
        )

    pim001_count = sum(1 for f in findings if f.rule_id == "PIM-001")
    evaluations.append(
        CheckEvaluation(
            rule_id="PIM-001",
            title=rule_titles["PIM-001"],
            status=CheckStatus.TRIGGERED if pim001_count > 0 else CheckStatus.PASSED,
            finding_count=pim001_count,
        )
    )

    # ------------------------------------------------------------------
    # PIM-002: Weak PIM activation policy (requires Entra ID P2)
    # ------------------------------------------------------------------
    if pim002_gap is not None:
        reason, detail = pim002_gap
        evaluations.append(
            CheckEvaluation(
                rule_id="PIM-002",
                title=rule_titles["PIM-002"],
                status=CheckStatus.NOT_EVALUATED,
                reason=reason,
                detail=detail,
            )
        )
    elif not snapshot.role_policies and col.get("role_policies") != "collected":
        reason = (
            NotEvaluatedReason.LICENCE_REQUIRED
            if meta.entra_p2_enabled is not True
            else NotEvaluatedReason.TELEMETRY_UNAVAILABLE
        )
        detail = (
            "Entra ID P2 licence or PIM role activation policy telemetry is required "
            "to evaluate PIM-002."
        )
        evaluations.append(
            CheckEvaluation(
                rule_id="PIM-002",
                title=rule_titles["PIM-002"],
                status=CheckStatus.NOT_EVALUATED,
                reason=reason,
                detail=detail,
            )
        )
    else:
        for policy in sorted(snapshot.role_policies, key=lambda p: p.role_name):
            if not is_privileged_directory_role(policy.role_name):
                continue

            weaknesses: list[str] = []
            if not policy.requires_phishing_resistant_mfa and not policy.requires_auth_context:
                weaknesses.append(
                    "activation does not require phishing-resistant MFA or an authentication context"
                )
            if policy.role_name in STANDING_RESTRICTED_ROLES and not policy.requires_approval:
                weaknesses.append("Tier-0 role activation lacks a peer approval gate")
            if policy.max_activation_duration_hours > 8.0:
                weaknesses.append(
                    f"maximum activation duration ({policy.max_activation_duration_hours:g}h) "
                    "exceeds the 8-hour benchmark"
                )

            if not weaknesses:
                continue

            subject_id = policy.role_definition_id or f"role::{policy.role_name}"
            findings.append(
                _build_finding(
                    rule_id="PIM-002",
                    title=rule_titles["PIM-002"],
                    severity=Severity.HIGH,
                    subject_id=subject_id,
                    subject_name=policy.role_name,
                    subject_type=PrincipalType.DIRECTORY_ROLE,
                    summary=(
                        f"PIM activation policy for {policy.role_name} is weakened: "
                        f"{'; '.join(weaknesses)}."
                    ),
                    remediation_id="REM-PIM-002",
                    evidence={
                        "role_name": policy.role_name,
                        "role_definition_id": policy.role_definition_id,
                        "requires_mfa": policy.requires_mfa,
                        "requires_phishing_resistant_mfa": policy.requires_phishing_resistant_mfa,
                        "requires_auth_context": policy.requires_auth_context,
                        "requires_approval": policy.requires_approval,
                        "max_activation_duration_hours": policy.max_activation_duration_hours,
                        "weaknesses": weaknesses,
                    },
                )
            )

        pim002_count = sum(1 for f in findings if f.rule_id == "PIM-002")
        evaluations.append(
            CheckEvaluation(
                rule_id="PIM-002",
                title=rule_titles["PIM-002"],
                status=CheckStatus.TRIGGERED if pim002_count > 0 else CheckStatus.PASSED,
                finding_count=pim002_count,
            )
        )

    # ------------------------------------------------------------------
    # PIM-003: Global Admin count (2 to 4 benchmark) and break-glass hygiene
    # ------------------------------------------------------------------
    ga_principals = sorted(
        {
            ra.principal_id
            for ra in snapshot.role_assignments
            if ra.role_name == GLOBAL_ADMIN_ROLE
        }
    )
    if (snapshot.role_assignments or col.get("role_assignments") == "collected") and (
        len(ga_principals) < GLOBAL_ADMIN_MIN or len(ga_principals) > GLOBAL_ADMIN_MAX
    ):
        direction = (
            f"only {len(ga_principals)} Global Administrator(s) assigned (below minimum of "
            f"{GLOBAL_ADMIN_MIN}, creating tenant lockout risk)"
            if len(ga_principals) < GLOBAL_ADMIN_MIN
            else f"{len(ga_principals)} Global Administrators assigned across active and "
            f"eligible roles (exceeds benchmark of {GLOBAL_ADMIN_MIN} to {GLOBAL_ADMIN_MAX})"
        )
        findings.append(
            _build_finding(
                rule_id="PIM-003",
                title=rule_titles["PIM-003"],
                severity=Severity.HIGH,
                subject_id="role::Global Administrator",
                subject_name="Global Administrator Role",
                subject_type=PrincipalType.DIRECTORY_ROLE,
                summary=f"Global Administrator count is outside safe bounds: {direction}.",
                remediation_id="REM-PIM-003",
                discriminator="global-admin-count",
                evidence={
                    "check_type": "global_admin_count",
                    "global_admin_count": len(ga_principals),
                    "benchmark_min": GLOBAL_ADMIN_MIN,
                    "benchmark_max": GLOBAL_ADMIN_MAX,
                    "global_admin_principal_ids": ga_principals,
                },
            )
        )

    for bg_id in sorted(break_glass_ids):
        user = user_by_id.get(bg_id)
        if user is None:
            continue
        issues: list[str] = []
        if user.on_premises_sync_enabled:
            issues.append("break-glass account is on-premises synced instead of cloud-only")
        if not user.account_enabled:
            issues.append("break-glass account is disabled")

        auth_summary = auth_by_user_id.get(user.id)
        methods_lower = (
            {m.lower() for m in auth_summary.methods_registered} if auth_summary else set()
        )
        has_pr_mfa = user.fido2_registered or bool(methods_lower & _PHISHING_RESISTANT_METHODS)
        if not has_pr_mfa:
            issues.append(
                "break-glass account lacks phishing-resistant MFA (FIDO2, passkey, or certificate)"
            )

        if not issues:
            continue

        findings.append(
            _build_finding(
                rule_id="PIM-003",
                title=rule_titles["PIM-003"],
                severity=Severity.CRITICAL,
                subject_id=user.id,
                subject_name=user.display_name,
                subject_type=PrincipalType.HUMAN_USER,
                summary=(
                    f"Break-glass emergency account {user.display_name} "
                    f"({user.user_principal_name}) has hygiene failure(s): {'; '.join(issues)}."
                ),
                remediation_id="REM-PIM-003",
                discriminator="break-glass-hygiene",
                evidence={
                    "check_type": "break_glass_hygiene",
                    "user_principal_name": user.user_principal_name,
                    "issues": issues,
                    "on_premises_sync_enabled": user.on_premises_sync_enabled,
                    "account_enabled": user.account_enabled,
                    "fido2_registered": user.fido2_registered,
                    "methods_registered": (
                        list(auth_summary.methods_registered) if auth_summary else []
                    ),
                },
            )
        )

    pim003_count = sum(1 for f in findings if f.rule_id == "PIM-003")
    evaluations.append(
        CheckEvaluation(
            rule_id="PIM-003",
            title=rule_titles["PIM-003"],
            status=CheckStatus.TRIGGERED if pim003_count > 0 else CheckStatus.PASSED,
            finding_count=pim003_count,
        )
    )

    return findings, evaluations
