"""Bounded breadth-first search (BFS) traversal for transitive permission sprawl."""

from collections import deque

from entra_ai_audit.models.enums import EdgeType
from entra_ai_audit.models.permissions import PermissionEdge

DELEGATION_EDGES: frozenset[EdgeType] = frozenset(
    {
        EdgeType.DERIVES_FROM_BLUEPRINT,
        EdgeType.DELEGATES_TO_PARENT,
    }
)

TERMINAL_PRIV_EDGES: frozenset[EdgeType] = frozenset(
    {
        EdgeType.HAS_APP_ROLE,
        EdgeType.HAS_OAUTH_GRANT,
    }
)


def find_transitive_escalation_paths(
    start_id: str,
    adjacency: dict[str, list[PermissionEdge]],
    max_depth: int = 5,
) -> list[tuple[PermissionEdge, ...]]:
    """Find cycle-free transitive escalation paths from ``start_id`` to Tier 0 permissions.

    A valid escalation path traverses at least one delegation edge
    (``DERIVES_FROM_BLUEPRINT`` or ``DELEGATES_TO_PARENT``) and terminates at a
    privileged ``HAS_APP_ROLE`` or tenant-wide ``HAS_OAUTH_GRANT`` edge within
    ``max_depth`` total edges.

    Deterministic due to pre-sorted adjacency lists.
    """
    discovered: list[tuple[PermissionEdge, ...]] = []
    queue: deque[tuple[str, tuple[PermissionEdge, ...], frozenset[str]]] = deque(
        [(start_id, (), frozenset({start_id}))]
    )

    while queue:
        current_id, path, visited = queue.popleft()
        if len(path) >= max_depth:
            continue

        for edge in adjacency.get(current_id, ()):
            if edge.target_id in visited:
                continue

            next_path = (*path, edge)

            if edge.edge_type in DELEGATION_EDGES:
                queue.append((edge.target_id, next_path, visited | {edge.target_id}))
            elif edge.edge_type in TERMINAL_PRIV_EDGES and edge.is_privileged:
                delegation_hops = sum(1 for e in path if e.edge_type in DELEGATION_EDGES)
                if delegation_hops >= 1:
                    discovered.append(next_path)

    return discovered


def find_delegation_chains(
    start_id: str,
    adjacency: dict[str, list[PermissionEdge]],
    max_depth: int = 5,
) -> list[tuple[PermissionEdge, ...]]:
    """Find maximal cycle-free delegation chains starting at ``start_id``.

    Returns chains composed strictly of delegation edges (``DERIVES_FROM_BLUEPRINT``
    or ``DELEGATES_TO_PARENT``) up to ``max_depth`` hops.
    """
    maximal_chains: list[tuple[PermissionEdge, ...]] = []
    queue: deque[tuple[str, tuple[PermissionEdge, ...], frozenset[str]]] = deque(
        [(start_id, (), frozenset({start_id}))]
    )

    while queue:
        current_id, path, visited = queue.popleft()
        delegation_neighbours = [
            edge
            for edge in adjacency.get(current_id, ())
            if edge.edge_type in DELEGATION_EDGES and edge.target_id not in visited
        ]
        if not delegation_neighbours or len(path) >= max_depth:
            if path:
                maximal_chains.append(path)
            continue

        for edge in delegation_neighbours:
            queue.append((edge.target_id, (*path, edge), visited | {edge.target_id}))

    return maximal_chains
