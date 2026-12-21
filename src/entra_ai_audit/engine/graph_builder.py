"""Deterministic graph builder converting a TenantSnapshot into PermissionEdges."""

from collections import defaultdict

from entra_ai_audit.engine.catalogue import (
    SENSITIVE_APP_TAGS,
    is_privileged_directory_role,
    is_sensitive,
    is_tier0,
)
from entra_ai_audit.models.enums import (
    ConsentType,
    EdgeType,
    PrincipalType,
    RoleAssignmentKind,
)
from entra_ai_audit.models.permissions import PermissionEdge
from entra_ai_audit.models.snapshot import TenantSnapshot


def _resolve_principal_meta(
    snapshot: TenantSnapshot,
) -> dict[str, tuple[str, PrincipalType]]:
    """Index every known principal ID to its (display_name, PrincipalType)."""
    index: dict[str, tuple[str, PrincipalType]] = {}
    for user in snapshot.users:
        index[user.id] = (user.display_name, PrincipalType.HUMAN_USER)
    for sp in snapshot.service_principals:
        ptype = (
            PrincipalType.RESOURCE_API if sp.is_resource_api else PrincipalType.SERVICE_PRINCIPAL
        )
        index[sp.id] = (sp.display_name, ptype)
    for mi in snapshot.managed_identities:
        index[mi.id] = (mi.display_name, PrincipalType.MANAGED_IDENTITY)
    for bp in snapshot.agent_blueprints:
        index[bp.id] = (bp.display_name, PrincipalType.AGENT_BLUEPRINT)
    for grp in snapshot.groups:
        index[grp.id] = (grp.display_name, PrincipalType.SECURITY_GROUP)
    for cap in snapshot.conditional_access_policies:
        index[cap.id] = (cap.display_name, PrincipalType.CONDITIONAL_ACCESS_POLICY)
    return index


def resolve_sensitive_app_ids(snapshot: TenantSnapshot) -> set[str]:
    """Identify service principal IDs and app IDs classified as sensitive targets."""
    sensitive_ids: set[str] = set()
    sp_by_id = {sp.id: sp for sp in snapshot.service_principals}

    for sp in snapshot.service_principals:
        if any(tag in SENSITIVE_APP_TAGS for tag in sp.tags):
            sensitive_ids.add(sp.id)
            sensitive_ids.add(sp.app_id)

    for assignment in snapshot.app_role_assignments:
        if is_sensitive(assignment.app_role_value):
            sensitive_ids.add(assignment.principal_id)
            sp_obj = sp_by_id.get(assignment.principal_id)
            if sp_obj is not None:
                sensitive_ids.add(sp_obj.app_id)

    for grant in snapshot.oauth2_permission_grants:
        if grant.consent_type == ConsentType.ALL_PRINCIPALS and any(
            is_sensitive(scope) for scope in grant.scopes
        ):
            sensitive_ids.add(grant.client_id)
            sp_obj = sp_by_id.get(grant.client_id)
            if sp_obj is not None:
                sensitive_ids.add(sp_obj.app_id)

    return sensitive_ids


def build_permission_graph(
    snapshot: TenantSnapshot,
) -> dict[str, list[PermissionEdge]]:
    """Construct a deterministic sorted adjacency list of directed PermissionEdges."""
    meta = _resolve_principal_meta(snapshot)
    sensitive_app_ids = resolve_sensitive_app_ids(snapshot)
    sp_by_app_id = {sp.app_id: sp for sp in snapshot.service_principals}
    adjacency: dict[str, list[PermissionEdge]] = defaultdict(list)

    def _lookup(principal_id: str, default_type: PrincipalType) -> tuple[str, PrincipalType]:
        return meta.get(principal_id, (principal_id, default_type))

    # 1. AgentBlueprint delegation edges
    for bp in snapshot.agent_blueprints:
        if not bp.account_enabled:
            continue
        if bp.delegated_from_blueprint_id:
            target_name, target_type = _lookup(
                bp.delegated_from_blueprint_id,
                PrincipalType.AGENT_BLUEPRINT,
            )
            adjacency[bp.id].append(
                PermissionEdge(
                    source_id=bp.id,
                    source_name=bp.display_name,
                    source_type=PrincipalType.AGENT_BLUEPRINT,
                    target_id=bp.delegated_from_blueprint_id,
                    target_name=target_name,
                    target_type=target_type,
                    edge_type=EdgeType.DERIVES_FROM_BLUEPRINT,
                    permission="DERIVES_FROM_BLUEPRINT",
                    evidence_ref=bp.blueprint_id,
                )
            )
        if bp.parent_principal_id:
            target_name, target_type = _lookup(
                bp.parent_principal_id,
                PrincipalType.SERVICE_PRINCIPAL,
            )
            adjacency[bp.id].append(
                PermissionEdge(
                    source_id=bp.id,
                    source_name=bp.display_name,
                    source_type=PrincipalType.AGENT_BLUEPRINT,
                    target_id=bp.parent_principal_id,
                    target_name=target_name,
                    target_type=target_type,
                    edge_type=EdgeType.DELEGATES_TO_PARENT,
                    permission="DELEGATES_TO_PARENT",
                    evidence_ref=bp.blueprint_id,
                )
            )

    # 2. AppRoleAssignment edges
    for assignment in snapshot.app_role_assignments:
        src_name, src_type = _lookup(assignment.principal_id, assignment.principal_type)
        tgt_name, tgt_type = _lookup(assignment.resource_id, PrincipalType.RESOURCE_API)
        adjacency[assignment.principal_id].append(
            PermissionEdge(
                source_id=assignment.principal_id,
                source_name=src_name,
                source_type=src_type,
                target_id=assignment.resource_id,
                target_name=tgt_name,
                target_type=tgt_type,
                edge_type=EdgeType.HAS_APP_ROLE,
                permission=assignment.app_role_value,
                is_privileged=is_tier0(assignment.app_role_value),
                evidence_ref=assignment.id,
            )
        )

    # 3. OAuth2PermissionGrant edges (one edge per sorted scope)
    for grant in snapshot.oauth2_permission_grants:
        src_name, src_type = _lookup(grant.client_id, PrincipalType.SERVICE_PRINCIPAL)
        tgt_name, tgt_type = _lookup(grant.resource_id, PrincipalType.RESOURCE_API)
        for scope in grant.scopes:
            privileged = grant.consent_type == ConsentType.ALL_PRINCIPALS and is_tier0(scope)
            adjacency[grant.client_id].append(
                PermissionEdge(
                    source_id=grant.client_id,
                    source_name=src_name,
                    source_type=src_type,
                    target_id=grant.resource_id,
                    target_name=tgt_name,
                    target_type=tgt_type,
                    edge_type=EdgeType.HAS_OAUTH_GRANT,
                    permission=scope,
                    consent_type=grant.consent_type,
                    is_privileged=privileged,
                    evidence_ref=grant.id,
                )
            )

    # 4. SecurityGroup membership, assigned directory role, and sensitive app edges
    for group in snapshot.groups:
        for member_id in group.member_ids:
            if member_id == group.id:
                continue
            member_name, member_type = _lookup(member_id, PrincipalType.HUMAN_USER)
            adjacency[member_id].append(
                PermissionEdge(
                    source_id=member_id,
                    source_name=member_name,
                    source_type=member_type,
                    target_id=group.id,
                    target_name=group.display_name,
                    target_type=PrincipalType.SECURITY_GROUP,
                    edge_type=EdgeType.MEMBER_OF,
                    permission="MEMBER_OF",
                    evidence_ref=f"{group.id}:member:{member_id}",
                )
            )

        for role_name in group.assigned_roles:
            role_node_id = f"role::{role_name}"
            adjacency[group.id].append(
                PermissionEdge(
                    source_id=group.id,
                    source_name=group.display_name,
                    source_type=PrincipalType.SECURITY_GROUP,
                    target_id=role_node_id,
                    target_name="Entra Directory Role",
                    target_type=PrincipalType.DIRECTORY_ROLE,
                    edge_type=EdgeType.HAS_DIRECTORY_ROLE,
                    permission=role_name,
                    is_privileged=is_privileged_directory_role(role_name),
                    evidence_ref=f"{group.id}:role:{role_name}",
                )
            )

        for app_ref in group.assigned_app_ids:
            sp_target = sp_by_app_id.get(app_ref)
            resolved_id = sp_target.id if sp_target is not None else app_ref
            tgt_name, tgt_type = _lookup(resolved_id, PrincipalType.SERVICE_PRINCIPAL)
            is_priv_app = app_ref in sensitive_app_ids or resolved_id in sensitive_app_ids
            adjacency[group.id].append(
                PermissionEdge(
                    source_id=group.id,
                    source_name=group.display_name,
                    source_type=PrincipalType.SECURITY_GROUP,
                    target_id=resolved_id,
                    target_name=tgt_name,
                    target_type=tgt_type,
                    edge_type=EdgeType.HAS_APP_ROLE,
                    permission="Sensitive App Access" if is_priv_app else "App Assignment",
                    is_privileged=is_priv_app,
                    evidence_ref=f"{group.id}:app:{app_ref}",
                )
            )

    # 5. DirectoryRoleAssignment edges (active and PIM-eligible)
    existing_group_roles: set[tuple[str, str]] = {
        (grp.id, role_name) for grp in snapshot.groups for role_name in grp.assigned_roles
    }
    for role_asgn in snapshot.role_assignments:
        if (
            role_asgn.assignment_kind == RoleAssignmentKind.ACTIVE
            and (role_asgn.principal_id, role_asgn.role_name) in existing_group_roles
        ):
            continue
        src_name, src_type = _lookup(role_asgn.principal_id, role_asgn.principal_type)
        role_node_id = f"role::{role_asgn.role_name}"
        edge_type = (
            EdgeType.ELIGIBLE_FOR_ROLE
            if role_asgn.assignment_kind == RoleAssignmentKind.ELIGIBLE
            else EdgeType.HAS_DIRECTORY_ROLE
        )
        adjacency[role_asgn.principal_id].append(
            PermissionEdge(
                source_id=role_asgn.principal_id,
                source_name=src_name,
                source_type=src_type,
                target_id=role_node_id,
                target_name="Entra Directory Role",
                target_type=PrincipalType.DIRECTORY_ROLE,
                edge_type=edge_type,
                permission=role_asgn.role_name,
                is_privileged=is_privileged_directory_role(role_asgn.role_name),
                evidence_ref=role_asgn.id,
            )
        )

    # Sort every adjacency list deterministically
    sorted_adjacency: dict[str, list[PermissionEdge]] = {}
    for node_id in sorted(adjacency):
        sorted_adjacency[node_id] = sorted(
            adjacency[node_id],
            key=lambda e: (e.target_id, e.edge_type.value, e.permission, e.evidence_ref),
        )
    return sorted_adjacency
