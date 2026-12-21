"""Deterministic AD & Entra Groups hygiene pack rules (GRP-001 to GRP-004)."""

import hashlib
import re
from collections import defaultdict
from typing import Any

from entra_ai_audit.engine.catalogue import is_privileged_directory_role
from entra_ai_audit.engine.graph_builder import resolve_sensitive_app_ids
from entra_ai_audit.engine.packs import GROUPS_RULES
from entra_ai_audit.engine.traversal import find_nested_group_privilege_paths
from entra_ai_audit.mappings import get_control_mappings
from entra_ai_audit.models.enums import (
    CheckStatus,
    NotEvaluatedReason,
    PrincipalType,
    RiskCategory,
    Severity,
)
from entra_ai_audit.models.findings import AuditFinding, CheckEvaluation
from entra_ai_audit.models.permissions import PermissionEdge
from entra_ai_audit.models.snapshot import TenantSnapshot

_BROAD_UPN_OR_MAIL_RE = re.compile(
    r"user\.(?:userprincipalname|mail)\s+-(?:contains|startswith)\b",
    flags=re.IGNORECASE,
)
_ALL_USERS_RE = re.compile(
    r"(?:user\.objectid\s+-ne\s+null|user\.accountenabled\s+-eq\s+true\s*$)",
    flags=re.IGNORECASE,
)
_MEMBER_GUARD_RE = re.compile(
    r"user\.usertype\s+-eq\s+['\"]member['\"]|user\.usertype\s+-ne\s+['\"]guest['\"]",
    flags=re.IGNORECASE,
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


def _make_finding_id(rule_id: str, subject_id: str, discriminator: str = "") -> str:
    raw = f"{rule_id}|{subject_id}|{discriminator}".encode()
    digest = hashlib.sha256(raw).hexdigest()[:12]
    return f"FND-{rule_id}-{digest}"


def _unique_edges(paths: list[tuple[PermissionEdge, ...]]) -> tuple[PermissionEdge, ...]:
    seen: set[tuple[str, str, str, str, str]] = set()
    ordered: list[PermissionEdge] = []
    for path in paths:
        for edge in path:
            key = (
                edge.source_id,
                edge.target_id,
                edge.edge_type.value,
                edge.permission,
                edge.evidence_ref,
            )
            if key not in seen:
                seen.add(key)
                ordered.append(edge)
    return tuple(ordered)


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
        category=RiskCategory.GROUP_HYBRID_GOVERNANCE,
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


def has_groups_data(snapshot: TenantSnapshot) -> bool:
    """Return True if the snapshot contains group inventory or explicit groups status."""
    col_state = snapshot.metadata.collection_status.get("groups", "")
    return bool(snapshot.groups) or col_state == "collected" or col_state in _UNAVAILABLE_STATES


def evaluate_groups_pack(
    snapshot: TenantSnapshot,
    adjacency: dict[str, list[PermissionEdge]],
    *,
    max_depth: int = 6,
    explicit_pack_request: bool = False,
) -> tuple[list[AuditFinding], list[CheckEvaluation]]:
    """Evaluate GRP-001 through GRP-004 against a TenantSnapshot."""
    col_state = snapshot.metadata.collection_status.get("groups", "")
    if col_state in _UNAVAILABLE_STATES:
        reason = (
            NotEvaluatedReason.LICENCE_REQUIRED
            if col_state == "licence_required"
            else (
                NotEvaluatedReason.PERMISSION_MISSING
                if col_state in {"permission_missing", "forbidden_permission"}
                else NotEvaluatedReason.TELEMETRY_UNAVAILABLE
            )
        )
        return [], [
            CheckEvaluation(
                rule_id=rule_id,
                title=rule_title,
                status=CheckStatus.NOT_EVALUATED,
                reason=reason,
                detail="Security group inventory was unavailable during snapshot collection.",
            )
            for rule_id, rule_title in GROUPS_RULES
        ]

    if not snapshot.groups and col_state != "collected" and not explicit_pack_request:
        return [], []

    as_of = snapshot.metadata.as_of_date
    active_user_ids = {u.id for u in snapshot.users if u.account_enabled}
    disabled_user_ids = {u.id for u in snapshot.users if not u.account_enabled}
    sensitive_app_ids = resolve_sensitive_app_ids(snapshot)
    bfs_depth = max(max_depth, 6)

    findings: list[AuditFinding] = []

    # Pre-compute which groups reach privileged roles or sensitive apps (directly or via nesting)
    group_priv_paths: dict[str, list[tuple[PermissionEdge, ...]]] = {}
    privileged_group_ids: set[str] = set()
    for grp in sorted(snapshot.groups, key=lambda g: g.id):
        paths = find_nested_group_privilege_paths(
            grp.id, adjacency, min_group_hops=0, max_depth=bfs_depth
        )
        group_priv_paths[grp.id] = paths
        has_direct_priv = (
            grp.is_role_assignable
            or any(is_privileged_directory_role(r) for r in grp.assigned_roles)
            or any(app_id in sensitive_app_ids for app_id in grp.assigned_app_ids)
        )
        if has_direct_priv or paths:
            privileged_group_ids.add(grp.id)

    # ------------------------------------------------------------------
    # GRP-001: Nested group privilege escalation (2+ MEMBER_OF hops)
    # ------------------------------------------------------------------
    nested_candidates: list[tuple[str, str, PrincipalType, str]] = []
    for user in sorted(snapshot.users, key=lambda u: u.id):
        if user.account_enabled:
            nested_candidates.append(
                (user.id, user.display_name, PrincipalType.HUMAN_USER, user.user_type)
            )
    for sp in sorted(snapshot.service_principals, key=lambda s: s.id):
        if sp.account_enabled and not sp.is_resource_api:
            nested_candidates.append(
                (sp.id, sp.display_name, PrincipalType.SERVICE_PRINCIPAL, "ServicePrincipal")
            )
    for mi in sorted(snapshot.managed_identities, key=lambda m: m.id):
        if mi.account_enabled:
            nested_candidates.append(
                (mi.id, mi.display_name, PrincipalType.MANAGED_IDENTITY, "ManagedIdentity")
            )
    for bp in sorted(snapshot.agent_blueprints, key=lambda b: b.id):
        if bp.account_enabled:
            nested_candidates.append(
                (bp.id, bp.display_name, PrincipalType.AGENT_BLUEPRINT, "AgentBlueprint")
            )

    for subject_id, subject_name, subject_type, principal_subtype in nested_candidates:
        paths = find_nested_group_privilege_paths(
            subject_id,
            adjacency,
            min_group_hops=2,
            max_depth=bfs_depth,
        )
        if not paths:
            continue

        primary_path = paths[0]
        reached_privileges = sorted({p[-1].permission for p in paths})
        nested_group_ids = [e.target_id for e in primary_path[:-1]]
        group_hops = len(primary_path) - 1
        node_chain: list[str] = [primary_path[0].source_name]
        for edge in primary_path[:-1]:
            node_chain.append(edge.target_name)
        node_chain.append(f"{primary_path[-1].target_name} ({', '.join(reached_privileges)})")
        attack_path_tuple = tuple(node_chain)

        findings.append(
            _build_finding(
                rule_id="GRP-001",
                title="Nested Group Privilege Escalation",
                severity=Severity.CRITICAL,
                subject_id=subject_id,
                subject_name=subject_name,
                subject_type=subject_type,
                summary=(
                    f"{subject_name} ({principal_subtype}) inherits privileged entitlement(s) "
                    f"[{', '.join(reached_privileges)}] across {group_hops} nested security "
                    "group hops, obscuring effective administrative access."
                ),
                remediation_id="REM-GRP-001",
                attack_path=attack_path_tuple,
                attack_edges=_unique_edges(paths),
                evidence={
                    "group_hops": group_hops,
                    "hop_count": len(primary_path),
                    "principal_subtype": principal_subtype,
                    "nested_group_ids": nested_group_ids,
                    "reached_privileges": reached_privileges,
                    "attack_path": list(attack_path_tuple),
                },
            )
        )

    # ------------------------------------------------------------------
    # GRP-002: Hybrid on-premises synced AD group holding cloud privileges
    # ------------------------------------------------------------------
    for grp in sorted(snapshot.groups, key=lambda g: g.id):
        if not grp.on_premises_sync_enabled:
            continue
        paths = group_priv_paths.get(grp.id, [])
        if not paths:
            continue

        primary_path = paths[0]
        reached_privileges = sorted({p[-1].permission for p in paths})
        via_nesting = any(len(p) > 1 for p in paths)
        node_chain = [grp.display_name]
        for edge in primary_path[:-1]:
            node_chain.append(edge.target_name)
        node_chain.append(f"{primary_path[-1].target_name} ({', '.join(reached_privileges)})")

        findings.append(
            _build_finding(
                rule_id="GRP-002",
                title="Hybrid On-Premises Synced AD Group Holding Cloud Privileges",
                severity=Severity.HIGH,
                subject_id=grp.id,
                subject_name=grp.display_name,
                subject_type=PrincipalType.SECURITY_GROUP,
                summary=(
                    f"On-premises synced Active Directory group {grp.display_name} holds "
                    f"cloud privileged entitlement(s) [{', '.join(reached_privileges)}]"
                    f"{' via nested group membership' if via_nesting else ''}, creating an "
                    "on-premises AD to Entra ID Tier-0 escalation bridge."
                ),
                remediation_id="REM-GRP-002",
                attack_path=tuple(node_chain),
                attack_edges=_unique_edges(paths),
                evidence={
                    "on_premises_sync_enabled": True,
                    "on_premises_sam_account_name": grp.on_premises_sam_account_name or grp.display_name,
                    "reached_privileges": reached_privileges,
                    "via_nesting": via_nesting,
                    "member_count": len(grp.member_ids),
                    "assigned_roles": list(grp.assigned_roles),
                    "assigned_app_ids": list(grp.assigned_app_ids),
                },
            )
        )

    # ------------------------------------------------------------------
    # GRP-003: Ownerless or stale privileged security group
    # ------------------------------------------------------------------
    for grp in sorted(snapshot.groups, key=lambda g: g.id):
        if grp.id not in privileged_group_ids:
            continue

        active_owners = sorted(oid for oid in grp.owner_ids if oid in active_user_ids)
        disabled_owners = sorted(oid for oid in grp.owner_ids if oid in disabled_user_ids)
        is_ownerless = len(active_owners) == 0

        days_stale: int | None = None
        is_stale = False
        if grp.last_activity_date_time is not None:
            days_stale = (as_of - grp.last_activity_date_time).days
            is_stale = days_stale >= 90

        if not (is_ownerless or is_stale):
            continue

        reasons: list[str] = []
        if is_ownerless:
            reasons.append(
                "all listed owners are disabled"
                if disabled_owners
                else "no active human owners are assigned"
            )
        if is_stale and days_stale is not None:
            reasons.append(f"inactive for {days_stale} days (>= 90-day threshold)")

        findings.append(
            _build_finding(
                rule_id="GRP-003",
                title="Ownerless or Stale Privileged Security Group",
                severity=Severity.MEDIUM,
                subject_id=grp.id,
                subject_name=grp.display_name,
                subject_type=PrincipalType.SECURITY_GROUP,
                summary=(
                    f"Privileged security group {grp.display_name} has governance gaps: "
                    f"{'; '.join(reasons)}."
                ),
                remediation_id="REM-GRP-003",
                evidence={
                    "is_ownerless": is_ownerless,
                    "is_stale": is_stale,
                    "days_stale": days_stale,
                    "listed_owner_ids": list(grp.owner_ids),
                    "disabled_owner_ids": disabled_owners,
                    "on_premises_sync_enabled": grp.on_premises_sync_enabled,
                    "on_premises_sam_account_name": grp.on_premises_sam_account_name,
                    "is_role_assignable": grp.is_role_assignable,
                    "assigned_roles": list(grp.assigned_roles),
                    "assigned_app_ids": list(grp.assigned_app_ids),
                },
            )
        )

    # ------------------------------------------------------------------
    # GRP-004: Overly broad or risky dynamic privileged group rule
    # ------------------------------------------------------------------
    for grp in sorted(snapshot.groups, key=lambda g: g.id):
        if not grp.is_dynamic or grp.id not in privileged_group_ids:
            continue

        rule_text = (grp.membership_rule or "").strip()
        proc_state = grp.membership_rule_processing_state
        risk_reasons: list[str] = []

        if proc_state is not None and proc_state.lower() != "on":
            risk_reasons.append(
                f"membership rule processing state is '{proc_state}' instead of 'On'"
            )
        if not rule_text:
            risk_reasons.append("dynamic membership rule expression is empty")
        else:
            if _ALL_USERS_RE.search(rule_text):
                risk_reasons.append("rule matches all directory users without scoping")
            if _BROAD_UPN_OR_MAIL_RE.search(rule_text):
                risk_reasons.append(
                    "broad -contains or -startsWith match on userPrincipalName or mail"
                )
            if "user." in rule_text.lower() and not _MEMBER_GUARD_RE.search(rule_text):
                risk_reasons.append(
                    "missing user.userType -eq 'Member' filter, allowing B2B guests to qualify"
                )

        if not risk_reasons:
            continue

        findings.append(
            _build_finding(
                rule_id="GRP-004",
                title="Overly Broad or Risky Dynamic Privileged Group Rule",
                severity=Severity.HIGH,
                subject_id=grp.id,
                subject_name=grp.display_name,
                subject_type=PrincipalType.SECURITY_GROUP,
                summary=(
                    f"Dynamic privileged security group {grp.display_name} uses a risky "
                    f"membership rule: {'; '.join(risk_reasons)}."
                ),
                remediation_id="REM-GRP-004",
                evidence={
                    "membership_rule": rule_text,
                    "membership_rule_processing_state": proc_state,
                    "risk_reasons": risk_reasons,
                    "on_premises_sync_enabled": grp.on_premises_sync_enabled,
                    "assigned_roles": list(grp.assigned_roles),
                    "assigned_app_ids": list(grp.assigned_app_ids),
                },
            )
        )

    counts: dict[str, int] = defaultdict(int)
    for item in findings:
        counts[item.rule_id] += 1

    evaluations = [
        CheckEvaluation(
            rule_id=rule_id,
            title=rule_title,
            status=CheckStatus.TRIGGERED if counts.get(rule_id, 0) > 0 else CheckStatus.PASSED,
            finding_count=counts.get(rule_id, 0),
        )
        for rule_id, rule_title in GROUPS_RULES
    ]
    return findings, evaluations
