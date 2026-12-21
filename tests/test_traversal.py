"""Unit tests for bounded BFS attack-path traversal edge cases."""

from entra_ai_audit.engine.traversal import (
    find_delegation_chains,
    find_transitive_escalation_paths,
)
from entra_ai_audit.models.enums import EdgeType, PrincipalType
from entra_ai_audit.models.permissions import PermissionEdge


def _deleg_edge(
    src: str,
    tgt: str,
    edge_type: EdgeType = EdgeType.DERIVES_FROM_BLUEPRINT,
) -> PermissionEdge:
    return PermissionEdge(
        source_id=src,
        source_name=src,
        source_type=PrincipalType.AGENT_BLUEPRINT,
        target_id=tgt,
        target_name=tgt,
        target_type=PrincipalType.AGENT_BLUEPRINT,
        edge_type=edge_type,
        permission=edge_type.value,
        evidence_ref=f"ref-{src}-{tgt}",
    )


def _priv_edge(src: str, tgt: str = "graph", perm: str = "Mail.ReadWrite") -> PermissionEdge:
    return PermissionEdge(
        source_id=src,
        source_name=src,
        source_type=PrincipalType.SERVICE_PRINCIPAL,
        target_id=tgt,
        target_name="Microsoft Graph",
        target_type=PrincipalType.RESOURCE_API,
        edge_type=EdgeType.HAS_APP_ROLE,
        permission=perm,
        is_privileged=True,
        evidence_ref=f"role-{src}-{perm}",
    )


def test_direct_two_node_cycle_terminates_cleanly() -> None:
    adj = {
        "A": [_deleg_edge("A", "B")],
        "B": [_deleg_edge("B", "A"), _priv_edge("B")],
    }
    paths = find_transitive_escalation_paths("A", adj, max_depth=5)
    assert len(paths) == 1
    assert [e.target_id for e in paths[0]] == ["B", "graph"]


def test_self_loop_is_ignored() -> None:
    adj = {
        "A": [_deleg_edge("A", "A"), _priv_edge("A")],
    }
    paths = find_transitive_escalation_paths("A", adj, max_depth=5)
    assert paths == []


def test_three_node_cycle_without_exit_terminates() -> None:
    adj = {
        "A": [_deleg_edge("A", "B")],
        "B": [_deleg_edge("B", "C")],
        "C": [_deleg_edge("C", "A")],
    }
    assert find_transitive_escalation_paths("A", adj, max_depth=5) == []
    chains = find_delegation_chains("A", adj, max_depth=5)
    assert len(chains) == 1
    assert [e.target_id for e in chains[0]] == ["B", "C"]


def test_diamond_convergence_discovers_both_paths_deterministically() -> None:
    adj = {
        "A": [_deleg_edge("A", "B"), _deleg_edge("A", "C")],
        "B": [_deleg_edge("B", "D", EdgeType.DELEGATES_TO_PARENT)],
        "C": [_deleg_edge("C", "D", EdgeType.DELEGATES_TO_PARENT)],
        "D": [_priv_edge("D", perm="RoleManagement.ReadWrite.Directory")],
    }
    paths = find_transitive_escalation_paths("A", adj, max_depth=5)
    assert len(paths) == 2
    assert [[e.target_id for e in p] for p in paths] == [
        ["B", "D", "graph"],
        ["C", "D", "graph"],
    ]


def test_max_depth_cutoff_blocks_depth_six_chain() -> None:
    # A -> B -> C -> D -> E -> F -> graph has 6 edges (> max_depth=5)
    adj = {
        "A": [_deleg_edge("A", "B")],
        "B": [_deleg_edge("B", "C")],
        "C": [_deleg_edge("C", "D")],
        "D": [_deleg_edge("D", "E")],
        "E": [_deleg_edge("E", "F", EdgeType.DELEGATES_TO_PARENT)],
        "F": [_priv_edge("F")],
    }
    assert find_transitive_escalation_paths("A", adj, max_depth=5) == []
    # Increasing max_depth to 6 discovers the exact 6-edge chain
    paths_depth6 = find_transitive_escalation_paths("A", adj, max_depth=6)
    assert len(paths_depth6) == 1
    assert len(paths_depth6[0]) == 6


def test_direct_permission_without_delegation_is_not_transitive() -> None:
    adj = {"A": [_priv_edge("A")]}
    assert find_transitive_escalation_paths("A", adj, max_depth=5) == []
