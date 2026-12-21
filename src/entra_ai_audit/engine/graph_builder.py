"""Deterministic graph builder converting a TenantSnapshot into PermissionEdges."""

from collections import defaultdict

from entra_ai_audit.engine.catalogue import is_tier0
from entra_ai_audit.models.enums import ConsentType, EdgeType, PrincipalType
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
    return index


def build_permission_graph(
    snapshot: TenantSnapshot,
) -> dict[str, list[PermissionEdge]]:
    """Construct a deterministic sorted adjacency list of directed PermissionEdges."""
    meta = _resolve_principal_meta(snapshot)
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

    # Sort every adjacency list deterministically
    sorted_adjacency: dict[str, list[PermissionEdge]] = {}
    for node_id in sorted(adjacency):
        sorted_adjacency[node_id] = sorted(
            adjacency[node_id],
            key=lambda e: (e.target_id, e.edge_type.value, e.permission, e.evidence_ref),
        )
    return sorted_adjacency
