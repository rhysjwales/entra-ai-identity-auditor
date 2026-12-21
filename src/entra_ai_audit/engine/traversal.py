"""Bounded breadth-first search (BFS) traversal for transitive permission sprawl and group nesting."""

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

GROUP_PRIV_TERMINAL_EDGES: frozenset[EdgeType] = frozenset(
    {
        EdgeType.HAS_DIRECTORY_ROLE,
        EdgeType.ELIGIBLE_FOR_ROLE,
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


def _reconstruct_edge_path(
    target_id: str,
    start_id: str,
    parent_edge: dict[str, PermissionEdge],
) -> tuple[PermissionEdge, ...]:
    """Reconstruct shortest path from ``start_id`` to ``target_id`` via parent pointers."""
    edges: list[PermissionEdge] = []
    cursor = target_id
    while cursor != start_id:
        edge = parent_edge[cursor]
        edges.append(edge)
        cursor = edge.source_id
    edges.reverse()
    return tuple(edges)


def find_nested_group_privilege_paths(
    start_id: str,
    adjacency: dict[str, list[PermissionEdge]],
    *,
    min_group_hops: int = 2,
    max_depth: int = 6,
) -> list[tuple[PermissionEdge, ...]]:
    """Bounded, cycle-safe shortest-path BFS across ``MEMBER_OF`` edges to privileged targets.

    Uses a global ``visited`` set per start node so dense or cyclic group graphs
    run in O(V + E) time without exponential simple-path blowup.

    Returns one shortest path per unique ``(target_id, edge_type, permission)``
    reached through at least ``min_group_hops`` ``MEMBER_OF`` edges (up to
    ``max_depth`` total group hops).
    """
    visited: set[str] = {start_id}
    parent_edge: dict[str, PermissionEdge] = {}
    depth_of: dict[str, int] = {start_id: 0}
    queue: deque[str] = deque([start_id])

    discovered_by_target: dict[tuple[str, str, str], tuple[PermissionEdge, ...]] = {}

    while queue:
        current_id = queue.popleft()
        cur_depth = depth_of[current_id]

        for edge in adjacency.get(current_id, ()):
            if edge.edge_type == EdgeType.MEMBER_OF:
                if cur_depth < max_depth and edge.target_id not in visited:
                    visited.add(edge.target_id)
                    parent_edge[edge.target_id] = edge
                    depth_of[edge.target_id] = cur_depth + 1
                    queue.append(edge.target_id)
            elif (
                edge.edge_type in GROUP_PRIV_TERMINAL_EDGES
                and edge.is_privileged
                and cur_depth >= min_group_hops
            ):
                key = (edge.target_id, edge.edge_type.value, edge.permission)
                if key not in discovered_by_target:
                    prefix = _reconstruct_edge_path(current_id, start_id, parent_edge)
                    discovered_by_target[key] = (*prefix, edge)

    return sorted(
        discovered_by_target.values(),
        key=lambda path: (len(path), tuple((e.target_id, e.permission) for e in path)),
    )
