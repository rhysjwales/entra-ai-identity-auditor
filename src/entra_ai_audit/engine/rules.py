"""Deterministic threat detection rules NHI-001 through NHI-012."""

import hashlib
from collections import defaultdict
from datetime import datetime
from typing import Any

from entra_ai_audit.engine.catalogue import (
    MULTI_TENANT_AUDIENCES,
    is_sensitive,
    is_tier0,
)
from entra_ai_audit.engine.traversal import (
    find_delegation_chains,
    find_transitive_escalation_paths,
)
from entra_ai_audit.mappings import get_control_mappings
from entra_ai_audit.models.entities import (
    AgentBlueprint,
    ServicePrincipal,
)
from entra_ai_audit.models.enums import (
    CheckStatus,
    ConsentType,
    CredentialType,
    EdgeType,
    NotEvaluatedReason,
    PrincipalType,
    RiskCategory,
    Severity,
)
from entra_ai_audit.models.findings import AuditFinding, CheckEvaluation
from entra_ai_audit.models.permissions import (
    AppRoleAssignment,
    OAuth2PermissionGrant,
    PermissionEdge,
)
from entra_ai_audit.models.snapshot import TenantSnapshot

SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}

NHI_RULE_CATALOGUE: tuple[tuple[str, str], ...] = (
    ("NHI-001", "Transitive / Inherited High-Privilege Escalation Chain"),
    ("NHI-002", "Unverified Publisher with Tenant-Wide Sensitive OAuth Consent"),
    ("NHI-003", "Direct Over-Privileged Application Permission on NHI"),
    ("NHI-004", "Orphaned High-Privilege Non-Human Identity"),
    ("NHI-005", "Autonomous AI Agent Without Human Sponsor or Owner"),
    ("NHI-006", "Multi-Hop Agent Blueprint Delegation Sprawl"),
    ("NHI-007", "Managed Identity with Excessive Entra / Graph Privileges"),
    ("NHI-008", "Long-Lived Active Client Secret or Certificate"),
    ("NHI-009", "Expired Credential Retained on Active NHI"),
    ("NHI-010", "Stale / Inactive NHI with Active Credentials & Permissions"),
    ("NHI-011", "Multi-Tenant Unverified Application with Sensitive Scopes"),
    ("NHI-012", "Active Credential Expiring Within 30 Days"),
)

_UNAVAILABLE_COLLECTION_STATES: frozenset[str] = frozenset(
    {
        "telemetry_unavailable",
        "unavailable",
        "licence_required",
        "permission_missing",
        "forbidden_permission",
    }
)


def make_finding_id(rule_id: str, subject_id: str, discriminator: str = "") -> str:
    """Create a deterministic, stable finding identifier."""
    raw = f"{rule_id}|{subject_id}|{discriminator}".encode()
    digest = hashlib.sha256(raw).hexdigest()[:12]
    return f"FND-{rule_id}-{digest}"


def _format_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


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
    category: RiskCategory,
    subject_id: str,
    subject_name: str,
    subject_type: PrincipalType,
    summary: str,
    remediation_id: str,
    evidence: dict[str, Any],
    attack_path: tuple[str, ...] = (),
    attack_edges: tuple[PermissionEdge, ...] = (),
) -> AuditFinding:
    return AuditFinding(
        finding_id=make_finding_id(rule_id, subject_id),
        rule_id=rule_id,
        title=title,
        severity=severity,
        category=category,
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


def evaluate_rules_with_status(
    snapshot: TenantSnapshot,
    adjacency: dict[str, list[PermissionEdge]],
    *,
    max_depth: int = 5,
) -> tuple[tuple[AuditFinding, ...], tuple[CheckEvaluation, ...]]:
    """Evaluate all deterministic rules and return findings plus per-rule check statuses."""
    as_of = snapshot.metadata.as_of_date
    sp_activity_status = snapshot.metadata.collection_status.get("sp_sign_in_activities", "")
    sign_in_telemetry_available = (
        snapshot.metadata.sign_in_telemetry_available
        and sp_activity_status not in _UNAVAILABLE_COLLECTION_STATES
    )
    nhi010_not_evaluated_subjects: list[str] = []

    # Pre-index entities and permissions
    active_user_ids = {u.id for u in snapshot.users if u.account_enabled}
    disabled_user_ids = {u.id for u in snapshot.users if not u.account_enabled}

    sp_by_id: dict[str, ServicePrincipal] = {sp.id: sp for sp in snapshot.service_principals}
    bp_by_id: dict[str, AgentBlueprint] = {bp.id: bp for bp in snapshot.agent_blueprints}

    assignments_by_principal: dict[str, list[AppRoleAssignment]] = defaultdict(list)
    for assignment in snapshot.app_role_assignments:
        assignments_by_principal[assignment.principal_id].append(assignment)

    grants_by_client: dict[str, list[OAuth2PermissionGrant]] = defaultdict(list)
    for grant in snapshot.oauth2_permission_grants:
        grants_by_client[grant.client_id].append(grant)

    findings: list[AuditFinding] = []

    # ------------------------------------------------------------------
    # NHI-001: Transitive / Inherited High-Privilege Escalation Chain
    # ------------------------------------------------------------------
    escalation_candidates: list[tuple[str, str, PrincipalType, str]] = []
    for bp in sorted(snapshot.agent_blueprints, key=lambda x: x.id):
        if bp.account_enabled:
            escalation_candidates.append(
                (bp.id, bp.display_name, PrincipalType.AGENT_BLUEPRINT, bp.trust_tier.value)
            )
    for sp in sorted(snapshot.service_principals, key=lambda x: x.id):
        if sp.account_enabled and not sp.is_resource_api and not sp.verified_publisher:
            escalation_candidates.append(
                (sp.id, sp.display_name, PrincipalType.SERVICE_PRINCIPAL, "Unverified")
            )

    for subject_id, subject_name, subject_type, trust_tier in escalation_candidates:
        paths = find_transitive_escalation_paths(subject_id, adjacency, max_depth=max_depth)
        if not paths:
            continue

        # Deduplicate shortest path per (target_resource_id, permission)
        best_by_perm: dict[tuple[str, str], tuple[PermissionEdge, ...]] = {}
        for path in paths:
            terminal = path[-1]
            key = (terminal.target_id, terminal.permission)
            existing = best_by_perm.get(key)
            if existing is None or len(path) < len(existing):
                best_by_perm[key] = path

        canonical_paths = sorted(
            best_by_perm.values(),
            key=lambda p: (len(p), tuple((e.target_id, e.permission) for e in p)),
        )
        primary_path = canonical_paths[0]
        reached_permissions = sorted({p[-1].permission for p in canonical_paths})
        bridge_principal_ids = sorted({edge.target_id for p in canonical_paths for edge in p[:-1]})
        hop_count = len(primary_path)

        node_chain: list[str] = [primary_path[0].source_name]
        for edge in primary_path[:-1]:
            node_chain.append(edge.target_name)
        node_chain.append(f"{primary_path[-1].target_name} ({', '.join(reached_permissions)})")
        attack_path_tuple = tuple(node_chain)

        findings.append(
            _build_finding(
                rule_id="NHI-001",
                title="Transitive / Inherited High-Privilege Escalation Chain",
                severity=Severity.CRITICAL,
                category=RiskCategory.AGENT_DELEGATION,
                subject_id=subject_id,
                subject_name=subject_name,
                subject_type=subject_type,
                summary=(
                    f"{subject_name} ({trust_tier}) can reach Tier 0 permission(s) "
                    f"[{', '.join(reached_permissions)}] via a {hop_count}-hop transitive "
                    "delegation chain, enabling inherited privilege escalation."
                ),
                remediation_id="REM-001",
                attack_path=attack_path_tuple,
                attack_edges=_unique_edges(canonical_paths),
                evidence={
                    "hop_count": hop_count,
                    "entry_trust_tier": trust_tier,
                    "bridge_principal_ids": bridge_principal_ids,
                    "reached_permissions": reached_permissions,
                    "attack_path": list(attack_path_tuple),
                },
            )
        )

    # ------------------------------------------------------------------
    # NHI-002: Unverified Publisher with Tenant-Wide Sensitive OAuth Consent
    # ------------------------------------------------------------------
    nhi002_grants: dict[str, list[OAuth2PermissionGrant]] = defaultdict(list)
    for grant in snapshot.oauth2_permission_grants:
        if grant.consent_type != ConsentType.ALL_PRINCIPALS:
            continue
        matched = [s for s in grant.scopes if is_sensitive(s)]
        if not matched:
            continue
        sp_client = sp_by_id.get(grant.client_id)
        bp_client = bp_by_id.get(grant.client_id)
        if sp_client is not None:
            if (
                sp_client.account_enabled
                and not sp_client.is_resource_api
                and not sp_client.verified_publisher
            ):
                nhi002_grants[sp_client.id].append(grant)
        elif (
            bp_client is not None and bp_client.account_enabled and not bp_client.publisher_verified
        ):
            nhi002_grants[bp_client.id].append(grant)

    for client_id in sorted(nhi002_grants):
        matched_grants = sorted(nhi002_grants[client_id], key=lambda g: g.id)
        matched_scopes = sorted({s for g in matched_grants for s in g.scopes if is_sensitive(s)})
        resource_ids = sorted({g.resource_id for g in matched_grants})
        grant_ids = [g.id for g in matched_grants]

        if client_id in sp_by_id:
            sp_c = sp_by_id[client_id]
            s_name = sp_c.display_name
            s_type = PrincipalType.SERVICE_PRINCIPAL
            owner_org = sp_c.app_owner_organization_id
        else:
            bp_c = bp_by_id[client_id]
            s_name = bp_c.display_name
            s_type = PrincipalType.AGENT_BLUEPRINT
            owner_org = None

        grant_edges = tuple(
            edge
            for edge in adjacency.get(client_id, ())
            if edge.edge_type == EdgeType.HAS_OAUTH_GRANT
            and edge.consent_type == ConsentType.ALL_PRINCIPALS
            and is_sensitive(edge.permission)
        )
        target_names = sorted({e.target_name for e in grant_edges}) or resource_ids
        attack_path = (
            s_name,
            f"{', '.join(target_names)} [AllPrincipals] ({', '.join(matched_scopes)})",
        )

        findings.append(
            _build_finding(
                rule_id="NHI-002",
                title="Unverified Publisher with Tenant-Wide Sensitive OAuth Consent",
                severity=Severity.CRITICAL,
                category=RiskCategory.PRIVILEGE_CONSENT,
                subject_id=client_id,
                subject_name=s_name,
                subject_type=s_type,
                summary=(
                    f"Unverified principal {s_name} holds tenant-wide (AllPrincipals) "
                    f"OAuth2 consent for sensitive scope(s): {', '.join(matched_scopes)}."
                ),
                remediation_id="REM-002",
                attack_path=attack_path,
                attack_edges=grant_edges,
                evidence={
                    "grant_id": grant_ids[0] if len(grant_ids) == 1 else grant_ids,
                    "grant_ids": grant_ids,
                    "client_id": client_id,
                    "matched_scopes": matched_scopes,
                    "resource_id": resource_ids[0] if len(resource_ids) == 1 else resource_ids,
                    "app_owner_organization_id": owner_org,
                },
            )
        )

    # ------------------------------------------------------------------
    # NHI-003: Direct Over-Privileged Application Permission on NHI
    # ------------------------------------------------------------------
    direct_nhi_subjects: list[tuple[str, str, PrincipalType]] = []
    for sp in sorted(snapshot.service_principals, key=lambda x: x.id):
        if sp.account_enabled and not sp.is_resource_api:
            direct_nhi_subjects.append((sp.id, sp.display_name, PrincipalType.SERVICE_PRINCIPAL))
    for bp in sorted(snapshot.agent_blueprints, key=lambda x: x.id):
        if bp.account_enabled:
            direct_nhi_subjects.append((bp.id, bp.display_name, PrincipalType.AGENT_BLUEPRINT))

    for subject_id, subject_name, subject_type in direct_nhi_subjects:
        tier0_assignments = sorted(
            [a for a in assignments_by_principal.get(subject_id, ()) if is_tier0(a.app_role_value)],
            key=lambda a: (a.app_role_value, a.id),
        )
        if not tier0_assignments:
            continue
        tier0_roles = sorted({a.app_role_value for a in tier0_assignments})
        assignment_ids = [a.id for a in tier0_assignments]
        resource_ids = sorted({a.resource_id for a in tier0_assignments})
        role_edges = tuple(
            edge
            for edge in adjacency.get(subject_id, ())
            if edge.edge_type == EdgeType.HAS_APP_ROLE and edge.is_privileged
        )
        findings.append(
            _build_finding(
                rule_id="NHI-003",
                title="Direct Over-Privileged Application Permission on NHI",
                severity=Severity.CRITICAL,
                category=RiskCategory.PRIVILEGE_CONSENT,
                subject_id=subject_id,
                subject_name=subject_name,
                subject_type=subject_type,
                summary=(
                    f"{subject_name} holds direct Tier 0 application permission(s): "
                    f"{', '.join(tier0_roles)}."
                ),
                remediation_id="REM-003",
                attack_edges=role_edges,
                evidence={
                    "assignment_ids": assignment_ids,
                    "tier0_roles": tier0_roles,
                    "resource_id": resource_ids[0] if len(resource_ids) == 1 else resource_ids,
                },
            )
        )

    # ------------------------------------------------------------------
    # NHI-004: Orphaned High-Privilege Non-Human Identity
    # ------------------------------------------------------------------
    orphan_candidates: list[tuple[str, str, PrincipalType, tuple[str, ...]]] = []
    for sp in sorted(snapshot.service_principals, key=lambda x: x.id):
        if sp.account_enabled and not sp.is_resource_api:
            orphan_candidates.append(
                (sp.id, sp.display_name, PrincipalType.SERVICE_PRINCIPAL, sp.owner_ids)
            )
    for mi in sorted(snapshot.managed_identities, key=lambda x: x.id):
        if mi.account_enabled:
            orphan_candidates.append(
                (mi.id, mi.display_name, PrincipalType.MANAGED_IDENTITY, mi.owner_ids)
            )

    for subject_id, subject_name, subject_type, owner_ids in orphan_candidates:
        active_owners = [oid for oid in owner_ids if oid in active_user_ids]
        if active_owners:
            continue

        priv_roles = [
            a.app_role_value
            for a in assignments_by_principal.get(subject_id, ())
            if is_sensitive(a.app_role_value)
        ]
        priv_scopes = [
            s
            for g in grants_by_client.get(subject_id, ())
            if g.consent_type == ConsentType.ALL_PRINCIPALS
            for s in g.scopes
            if is_sensitive(s)
        ]
        privileged_permissions = sorted(set(priv_roles + priv_scopes))
        if not privileged_permissions:
            continue

        disabled_owners = sorted(oid for oid in owner_ids if oid in disabled_user_ids)
        reason = (
            "all listed owners are disabled"
            if disabled_owners
            else "no active human owners are assigned"
        )
        findings.append(
            _build_finding(
                rule_id="NHI-004",
                title="Orphaned High-Privilege Non-Human Identity",
                severity=Severity.HIGH,
                category=RiskCategory.LIFECYCLE_OWNERSHIP,
                subject_id=subject_id,
                subject_name=subject_name,
                subject_type=subject_type,
                summary=(
                    f"{subject_name} holds sensitive permission(s) "
                    f"[{', '.join(privileged_permissions)}] but {reason}."
                ),
                remediation_id="REM-004",
                evidence={
                    "listed_owner_ids": list(owner_ids),
                    "disabled_owner_ids": disabled_owners,
                    "privileged_permissions": privileged_permissions,
                },
            )
        )

    # ------------------------------------------------------------------
    # NHI-005: Autonomous AI Agent Without Human Sponsor or Owner
    # ------------------------------------------------------------------
    for bp in sorted(snapshot.agent_blueprints, key=lambda x: x.id):
        if not bp.account_enabled or not bp.autonomous_execution:
            continue
        active_sponsors = sorted(uid for uid in bp.sponsor_user_ids if uid in active_user_ids)
        active_owners = sorted(uid for uid in bp.owner_ids if uid in active_user_ids)
        if active_sponsors and active_owners:
            continue
        missing_parts: list[str] = []
        if not active_sponsors:
            missing_parts.append("active human sponsor")
        if not active_owners:
            missing_parts.append("active human owner")
        findings.append(
            _build_finding(
                rule_id="NHI-005",
                title="Autonomous AI Agent Without Human Sponsor or Owner",
                severity=Severity.HIGH,
                category=RiskCategory.AGENT_DELEGATION,
                subject_id=bp.id,
                subject_name=bp.display_name,
                subject_type=PrincipalType.AGENT_BLUEPRINT,
                summary=(
                    f"Autonomous AI agent {bp.display_name} ({bp.blueprint_id}) executes "
                    f"without an {' or '.join(missing_parts)}."
                ),
                remediation_id="REM-005",
                evidence={
                    "blueprint_id": bp.blueprint_id,
                    "autonomous_execution": bp.autonomous_execution,
                    "active_sponsors": active_sponsors,
                    "active_owners": active_owners,
                },
            )
        )

    # ------------------------------------------------------------------
    # NHI-006: Multi-Hop Agent Blueprint Delegation Sprawl
    # ------------------------------------------------------------------
    for bp in sorted(snapshot.agent_blueprints, key=lambda x: x.id):
        if not bp.account_enabled:
            continue
        chains = [
            c for c in find_delegation_chains(bp.id, adjacency, max_depth=max_depth) if len(c) >= 2
        ]
        if not chains:
            continue
        deepest = sorted(
            chains,
            key=lambda c: (-len(c), tuple(e.target_id for e in c)),
        )[0]
        delegation_ids = [deepest[0].source_id, *(e.target_id for e in deepest)]
        delegation_names = (deepest[0].source_name, *(e.target_name for e in deepest))
        findings.append(
            _build_finding(
                rule_id="NHI-006",
                title="Multi-Hop Agent Blueprint Delegation Sprawl",
                severity=Severity.HIGH,
                category=RiskCategory.AGENT_DELEGATION,
                subject_id=bp.id,
                subject_name=bp.display_name,
                subject_type=PrincipalType.AGENT_BLUEPRINT,
                summary=(
                    f"{bp.display_name} delegates across {len(deepest)} hops "
                    f"({' -> '.join(delegation_names)}), obscuring consent and "
                    "accountability boundaries."
                ),
                remediation_id="REM-006",
                attack_path=delegation_names,
                attack_edges=deepest,
                evidence={
                    "delegation_depth": len(deepest),
                    "delegation_chain": delegation_ids,
                    "terminal_principal_id": deepest[-1].target_id,
                },
            )
        )

    # ------------------------------------------------------------------
    # NHI-007: Managed Identity with Excessive Entra / Graph Privileges
    # ------------------------------------------------------------------
    for mi in sorted(snapshot.managed_identities, key=lambda x: x.id):
        if not mi.account_enabled:
            continue
        mi_tier0 = sorted(
            [a for a in assignments_by_principal.get(mi.id, ()) if is_tier0(a.app_role_value)],
            key=lambda a: (a.app_role_value, a.id),
        )
        if not mi_tier0:
            continue
        tier0_roles = sorted({a.app_role_value for a in mi_tier0})
        mi_edges = tuple(
            edge
            for edge in adjacency.get(mi.id, ())
            if edge.edge_type == EdgeType.HAS_APP_ROLE and edge.is_privileged
        )
        findings.append(
            _build_finding(
                rule_id="NHI-007",
                title="Managed Identity with Excessive Entra / Graph Privileges",
                severity=Severity.HIGH,
                category=RiskCategory.PRIVILEGE_CONSENT,
                subject_id=mi.id,
                subject_name=mi.display_name,
                subject_type=PrincipalType.MANAGED_IDENTITY,
                summary=(
                    f"{mi.identity_type.value} managed identity {mi.display_name} holds "
                    f"Tier 0 Microsoft Graph role(s): {', '.join(tier0_roles)}."
                ),
                remediation_id="REM-007",
                attack_edges=mi_edges,
                evidence={
                    "identity_type": mi.identity_type.value,
                    "azure_resource_id": mi.azure_resource_id,
                    "assignment_ids": [a.id for a in mi_tier0],
                    "tier0_roles": tier0_roles,
                },
            )
        )

    # ------------------------------------------------------------------
    # NHI-008, NHI-009, NHI-010, NHI-012 on enabled SPs & AgentBlueprints
    # ------------------------------------------------------------------
    cred_and_stale_subjects: list[
        tuple[
            str,
            str,
            PrincipalType,
            ServicePrincipal | AgentBlueprint,
        ]
    ] = []
    for sp in sorted(snapshot.service_principals, key=lambda x: x.id):
        if sp.account_enabled and not sp.is_resource_api:
            cred_and_stale_subjects.append(
                (sp.id, sp.display_name, PrincipalType.SERVICE_PRINCIPAL, sp)
            )
    for bp in sorted(snapshot.agent_blueprints, key=lambda x: x.id):
        if bp.account_enabled:
            cred_and_stale_subjects.append(
                (bp.id, bp.display_name, PrincipalType.AGENT_BLUEPRINT, bp)
            )

    for subject_id, subject_name, subject_type, entity in cred_and_stale_subjects:
        active_creds = [c for c in entity.credentials if not c.is_expired(as_of)]
        expired_creds = [c for c in entity.credentials if c.is_expired(as_of)]

        # NHI-008: Long-Lived Active Client Secret or Certificate
        long_lived = sorted(
            [
                c
                for c in active_creds
                if c.lifetime_days > 365
                or (c.credential_type == CredentialType.SECRET and c.age_days(as_of) > 180)
            ],
            key=lambda c: c.key_id,
        )
        if long_lived:
            max_lifetime = max(c.lifetime_days for c in long_lived)
            max_age = max(c.age_days(as_of) for c in long_lived)
            cred_types = sorted({c.credential_type.value for c in long_lived})
            findings.append(
                _build_finding(
                    rule_id="NHI-008",
                    title="Long-Lived Active Client Secret or Certificate",
                    severity=Severity.MEDIUM,
                    category=RiskCategory.CREDENTIAL_HYGIENE,
                    subject_id=subject_id,
                    subject_name=subject_name,
                    subject_type=subject_type,
                    summary=(
                        f"{subject_name} has {len(long_lived)} active credential(s) "
                        f"exceeding rotation thresholds (max lifetime {max_lifetime} days, "
                        f"max age {max_age} days)."
                    ),
                    remediation_id="REM-008",
                    evidence={
                        "credential_ids": [c.key_id for c in long_lived],
                        "max_lifetime_days": max_lifetime,
                        "max_age_days": max_age,
                        "credential_types": cred_types,
                    },
                )
            )

        # NHI-009: Expired Credential Retained on Active NHI
        if expired_creds:
            sorted_expired = sorted(expired_creds, key=lambda c: (c.end_date_time, c.key_id))
            findings.append(
                _build_finding(
                    rule_id="NHI-009",
                    title="Expired Credential Retained on Active NHI",
                    severity=Severity.MEDIUM,
                    category=RiskCategory.CREDENTIAL_HYGIENE,
                    subject_id=subject_id,
                    subject_name=subject_name,
                    subject_type=subject_type,
                    summary=(
                        f"{subject_name} retains {len(sorted_expired)} expired credential(s), "
                        "indicating incomplete secret rotation hygiene."
                    ),
                    remediation_id="REM-009",
                    evidence={
                        "expired_credential_ids": [c.key_id for c in sorted_expired],
                        "earliest_expiry_utc": _format_utc(sorted_expired[0].end_date_time),
                    },
                )
            )

        # NHI-010: Stale / Inactive NHI with Active Credentials & Permissions
        perm_count = len(assignments_by_principal.get(subject_id, ())) + len(
            grants_by_client.get(subject_id, ())
        )
        if active_creds and perm_count > 0:
            if entity.last_sign_in_date_time is not None:
                reference_dt: datetime | None = entity.last_sign_in_date_time
            elif sign_in_telemetry_available:
                # Telemetry was available and no sign-in was recorded ("never signed in"),
                # so created_date_time is a legitimate proxy for inactivity.
                reference_dt = entity.created_date_time
            else:
                # Sign-in activity telemetry was unavailable (e.g. beta endpoint 403/404);
                # do not fall back to created_date_time and flag active apps as stale.
                reference_dt = None
                nhi010_not_evaluated_subjects.append(subject_id)

            if reference_dt is not None:
                days_inactive = (as_of - reference_dt).days
                if days_inactive >= 90:
                    findings.append(
                        _build_finding(
                            rule_id="NHI-010",
                            title="Stale / Inactive NHI with Active Credentials & Permissions",
                            severity=Severity.MEDIUM,
                            category=RiskCategory.LIFECYCLE_OWNERSHIP,
                            subject_id=subject_id,
                            subject_name=subject_name,
                            subject_type=subject_type,
                            summary=(
                                f"{subject_name} has been inactive for {days_inactive} days while "
                                f"retaining {len(active_creds)} active credential(s) and "
                                f"{perm_count} active permission record(s)."
                            ),
                            remediation_id="REM-010",
                            evidence={
                                "last_sign_in_date_time": (
                                    _format_utc(entity.last_sign_in_date_time)
                                    if entity.last_sign_in_date_time is not None
                                    else None
                                ),
                                "days_inactive": days_inactive,
                                "active_credential_count": len(active_creds),
                                "permission_count": perm_count,
                            },
                        )
                    )

        # NHI-012: Active Credential Expiring Within 30 Days
        expiring_soon = sorted(
            [c for c in entity.credentials if c.is_expiring_soon(as_of, window_days=30)],
            key=lambda c: (c.end_date_time, c.key_id),
        )
        if expiring_soon:
            min_days_remaining = min(c.days_until_expiry(as_of) for c in expiring_soon)
            findings.append(
                _build_finding(
                    rule_id="NHI-012",
                    title="Active Credential Expiring Within 30 Days",
                    severity=Severity.LOW,
                    category=RiskCategory.CREDENTIAL_HYGIENE,
                    subject_id=subject_id,
                    subject_name=subject_name,
                    subject_type=subject_type,
                    summary=(
                        f"{subject_name} has {len(expiring_soon)} credential(s) expiring within "
                        f"30 days (minimum {min_days_remaining} days remaining)."
                    ),
                    remediation_id="REM-012",
                    evidence={
                        "expiring_credential_ids": [c.key_id for c in expiring_soon],
                        "min_days_remaining": min_days_remaining,
                        "expiry_dates_utc": [_format_utc(c.end_date_time) for c in expiring_soon],
                    },
                )
            )

    # ------------------------------------------------------------------
    # NHI-011: Multi-Tenant Unverified Application with Sensitive Scopes
    # ------------------------------------------------------------------
    for sp in sorted(snapshot.service_principals, key=lambda x: x.id):
        if (
            not sp.account_enabled
            or sp.is_resource_api
            or sp.verified_publisher
            or sp.sign_in_audience not in MULTI_TENANT_AUDIENCES
        ):
            continue
        sensitive_roles = [
            a.app_role_value
            for a in assignments_by_principal.get(sp.id, ())
            if is_sensitive(a.app_role_value)
        ]
        sensitive_scopes = [
            s for g in grants_by_client.get(sp.id, ()) for s in g.scopes if is_sensitive(s)
        ]
        matched_permissions = sorted(set(sensitive_roles + sensitive_scopes))
        if not matched_permissions:
            continue
        findings.append(
            _build_finding(
                rule_id="NHI-011",
                title="Multi-Tenant Unverified Application with Sensitive Scopes",
                severity=Severity.MEDIUM,
                category=RiskCategory.PRIVILEGE_CONSENT,
                subject_id=sp.id,
                subject_name=sp.display_name,
                subject_type=PrincipalType.SERVICE_PRINCIPAL,
                summary=(
                    f"Multi-tenant unverified application {sp.display_name} "
                    f"({sp.sign_in_audience}) holds sensitive permission(s): "
                    f"{', '.join(matched_permissions)}."
                ),
                remediation_id="REM-011",
                evidence={
                    "sign_in_audience": sp.sign_in_audience,
                    "app_owner_organization_id": sp.app_owner_organization_id,
                    "matched_permissions": matched_permissions,
                },
            )
        )

    # Canonical output ordering: (severity_rank, rule_id, subject_id, finding_id)
    findings.sort(key=lambda f: (SEVERITY_RANK[f.severity], f.rule_id, f.subject_id, f.finding_id))
    ordered_findings = tuple(findings)

    finding_counts: dict[str, int] = defaultdict(int)
    for item in ordered_findings:
        finding_counts[item.rule_id] += 1

    evaluations: list[CheckEvaluation] = []
    unique_nhi010_skipped = tuple(sorted(set(nhi010_not_evaluated_subjects)))
    for rule_id, rule_title in NHI_RULE_CATALOGUE:
        count = finding_counts.get(rule_id, 0)
        if rule_id == "NHI-010" and not sign_in_telemetry_available:
            if sp_activity_status == "licence_required":
                nhi010_reason = NotEvaluatedReason.LICENCE_REQUIRED
            elif sp_activity_status in {"permission_missing", "forbidden_permission"}:
                nhi010_reason = NotEvaluatedReason.PERMISSION_MISSING
            else:
                nhi010_reason = NotEvaluatedReason.TELEMETRY_UNAVAILABLE

            if count == 0:
                subject_note = (
                    f" ({len(unique_nhi010_skipped)} subject(s) skipped)"
                    if unique_nhi010_skipped
                    else ""
                )
                evaluations.append(
                    CheckEvaluation(
                        rule_id=rule_id,
                        title=rule_title,
                        status=CheckStatus.NOT_EVALUATED,
                        finding_count=0,
                        reason=nhi010_reason,
                        detail=(
                            "Service principal sign-in activity telemetry was unavailable; "
                            "created_date_time fallback was suppressed to prevent false positives"
                            f"{subject_note}."
                        ),
                        affected_subject_ids=unique_nhi010_skipped,
                    )
                )
            else:
                evaluations.append(
                    CheckEvaluation(
                        rule_id=rule_id,
                        title=rule_title,
                        status=CheckStatus.TRIGGERED,
                        finding_count=count,
                        detail=(
                            f"Triggered on {count} subject(s) with recorded sign-in timestamps; "
                            f"{len(unique_nhi010_skipped)} subject(s) without sign-in data were "
                            "not evaluated because sign-in telemetry was unavailable."
                        ),
                        affected_subject_ids=unique_nhi010_skipped,
                    )
                )
        elif count > 0:
            evaluations.append(
                CheckEvaluation(
                    rule_id=rule_id,
                    title=rule_title,
                    status=CheckStatus.TRIGGERED,
                    finding_count=count,
                )
            )
        else:
            evaluations.append(
                CheckEvaluation(
                    rule_id=rule_id,
                    title=rule_title,
                    status=CheckStatus.PASSED,
                    finding_count=0,
                )
            )

    # Licence-aware and capability-gated Entra ID P2 checks (never fake a pass)
    evaluations.extend(_build_licence_and_capability_evaluations(snapshot))

    return ordered_findings, tuple(evaluations)


def _build_licence_and_capability_evaluations(
    snapshot: TenantSnapshot,
) -> list[CheckEvaluation]:
    """Record NOT_EVALUATED status for Entra ID P2 / Workload ID CA checks when applicable."""
    meta = snapshot.metadata
    col = meta.collection_status
    results: list[CheckEvaluation] = []

    pim_status = col.get("pim_policies", "")
    if meta.entra_p2_enabled is False or pim_status == "licence_required":
        results.append(
            CheckEvaluation(
                rule_id="PIM-003",
                title="Privileged Identity Management (PIM) Activation Policy Hygiene",
                status=CheckStatus.NOT_EVALUATED,
                reason=NotEvaluatedReason.LICENCE_REQUIRED,
                detail=(
                    "Requires Microsoft Entra ID P2 licence to evaluate PIM role activation "
                    "and eligibility policies."
                ),
            )
        )
    elif pim_status in {"permission_missing", "forbidden_permission"}:
        results.append(
            CheckEvaluation(
                rule_id="PIM-003",
                title="Privileged Identity Management (PIM) Activation Policy Hygiene",
                status=CheckStatus.NOT_EVALUATED,
                reason=NotEvaluatedReason.PERMISSION_MISSING,
                detail=(
                    "Required read-only permission (RoleManagement.Read.Directory or "
                    "RoleManagementPolicy.Read.Directory) was missing."
                ),
            )
        )
    elif pim_status in {"telemetry_unavailable", "unavailable"}:
        results.append(
            CheckEvaluation(
                rule_id="PIM-003",
                title="Privileged Identity Management (PIM) Activation Policy Hygiene",
                status=CheckStatus.NOT_EVALUATED,
                reason=NotEvaluatedReason.TELEMETRY_UNAVAILABLE,
                detail="PIM policy endpoint was unavailable during snapshot collection.",
            )
        )
    elif pim_status == "pack_disabled" or meta.entra_p2_enabled is True:
        results.append(
            CheckEvaluation(
                rule_id="PIM-003",
                title="Privileged Identity Management (PIM) Activation Policy Hygiene",
                status=CheckStatus.NOT_EVALUATED,
                reason=NotEvaluatedReason.PACK_DISABLED,
                detail="PIM hygiene pack is not enabled in this audit run.",
            )
        )

    ca_status = col.get("conditional_access_policies", "")
    if (
        meta.workload_id_premium_enabled is False
        or meta.entra_p2_enabled is False
        or ca_status == "licence_required"
    ):
        results.append(
            CheckEvaluation(
                rule_id="CA-003",
                title="Workload Identity Conditional Access Coverage",
                status=CheckStatus.NOT_EVALUATED,
                reason=NotEvaluatedReason.LICENCE_REQUIRED,
                detail=(
                    "Requires Microsoft Entra Workload ID Premium or Entra ID P2 licence "
                    "to evaluate Workload Identity Conditional Access policies."
                ),
            )
        )
    elif ca_status in {"permission_missing", "forbidden_permission"}:
        results.append(
            CheckEvaluation(
                rule_id="CA-003",
                title="Workload Identity Conditional Access Coverage",
                status=CheckStatus.NOT_EVALUATED,
                reason=NotEvaluatedReason.PERMISSION_MISSING,
                detail="Required read-only permission (Policy.Read.All) was missing.",
            )
        )
    elif ca_status in {"telemetry_unavailable", "unavailable"}:
        results.append(
            CheckEvaluation(
                rule_id="CA-003",
                title="Workload Identity Conditional Access Coverage",
                status=CheckStatus.NOT_EVALUATED,
                reason=NotEvaluatedReason.TELEMETRY_UNAVAILABLE,
                detail=(
                    "Conditional Access policy endpoint was unavailable during snapshot collection."
                ),
            )
        )
    elif (
        ca_status == "pack_disabled"
        or meta.workload_id_premium_enabled is True
        or meta.entra_p2_enabled is True
    ):
        results.append(
            CheckEvaluation(
                rule_id="CA-003",
                title="Workload Identity Conditional Access Coverage",
                status=CheckStatus.NOT_EVALUATED,
                reason=NotEvaluatedReason.PACK_DISABLED,
                detail="Conditional Access hygiene pack is not enabled in this audit run.",
            )
        )

    return results


def evaluate_all_rules(
    snapshot: TenantSnapshot,
    adjacency: dict[str, list[PermissionEdge]],
    *,
    max_depth: int = 5,
) -> tuple[AuditFinding, ...]:
    """Evaluate all 12 deterministic NHI rules against a TenantSnapshot."""
    findings, _evaluations = evaluate_rules_with_status(
        snapshot,
        adjacency,
        max_depth=max_depth,
    )
    return findings
