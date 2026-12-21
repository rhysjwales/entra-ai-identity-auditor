"""Pure-Python deterministic inline SVG renderers for risk gauge and attack-path graphs."""

import math
from collections import defaultdict
from collections.abc import Sequence
from html import escape

from entra_ai_audit.models.enums import ConsentType, EdgeType, PrincipalType, Severity
from entra_ai_audit.models.findings import AuditFinding
from entra_ai_audit.models.permissions import PermissionEdge

GRADE_COLOURS: dict[str, str] = {
    "A": "#15803d",
    "B": "#1d4ed8",
    "C": "#b45309",
    "D": "#c2410c",
    "F": "#b91c1c",
}

LEGEND_PALETTE: tuple[tuple[str, str], ...] = (
    ("#b91c1c", "Critical Subject"),
    ("#c2410c", "High-Risk Subject"),
    ("#1d4ed8", "Delegation Bridge / SP"),
    ("#334155", "High-Privilege Permission"),
    ("#475569", "Other Principal"),
)

Rect = tuple[float, float, float, float]  # (x1, y1, x2, y2)


def _wrap_text(text: str, max_chars: int = 28) -> list[str]:
    """Wrap an entity or permission label onto 1 to 3 lines without ellipsis truncation."""
    if ": " in text:
        prefix, suffix = text.split(": ", 1)
        first_line = f"{prefix}:"
        if len(suffix) <= max_chars + 8:
            return [first_line, suffix]
        # Split very long dotted permission suffix cleanly at dot boundaries
        parts = suffix.split(".")
        lines: list[str] = [first_line]
        current = ""
        for idx, part in enumerate(parts):
            token = part if idx == 0 else f".{part}"
            if current and len(current) + len(token) > max_chars + 6:
                lines.append(current)
                current = token.lstrip(".")
            else:
                current += token
        if current:
            lines.append(current)
        return lines

    if len(text) <= max_chars:
        return [text]

    words = text.split()
    if len(words) == 1:
        # Single long token: split at dot, hyphen, or chunk boundary
        for sep in (".", "-", "_"):
            if sep in text:
                segments = text.split(sep)
                out: list[str] = []
                cur = ""
                for seg in segments:
                    cand = seg if not cur else f"{cur}{sep}{seg}"
                    if cur and len(cand) > max_chars:
                        out.append(f"{cur}{sep}")
                        cur = seg
                    else:
                        cur = cand
                if cur:
                    out.append(cur)
                if len(out) <= 3:
                    return out
        return [text[i : i + max_chars] for i in range(0, len(text), max_chars)]

    # Balance words across 2 lines when possible so lines look visually even
    lines = []
    current_line = ""
    for word in words:
        candidate = word if not current_line else f"{current_line} {word}"
        if current_line and len(candidate) > max_chars:
            lines.append(current_line)
            current_line = word
        else:
            current_line = candidate
    if current_line:
        lines.append(current_line)
    return lines


def _rects_overlap(a: Rect, b: Rect, margin: float = 0.0) -> bool:
    """Return True if two axis-aligned rectangles overlap (including margin)."""
    return not (
        a[2] + margin <= b[0]
        or b[2] + margin <= a[0]
        or a[3] + margin <= b[1]
        or b[3] + margin <= a[1]
    )


def render_risk_gauge_svg(score: int, grade: str, posture_rating: str) -> str:
    """Render a deterministic inline SVG semicircular Risk Score gauge (0 to 100)."""
    clamped = max(0, min(100, score))
    colour = GRADE_COLOURS.get(grade, "#334155")

    cx, cy, r = 110.0, 102.0, 78.0
    circumference_half = math.pi * r
    filled = circumference_half * (clamped / 100.0)
    remaining = max(0.0, circumference_half - filled)

    arc_path = f"M {cx - r:.1f} {cy:.1f} A {r:.1f} {r:.1f} 0 0 1 {cx + r:.1f} {cy:.1f}"
    safe_grade = escape(grade)
    safe_posture = escape(posture_rating)

    return (
        f'<svg viewBox="0 0 220 132" width="220" height="132" role="img" '
        f'aria-label="Tenant Risk Score {clamped} out of 100, Grade {safe_grade} {safe_posture}">'
        f"<title>Tenant Risk Score: {clamped} / 100 (Grade {safe_grade} - {safe_posture})</title>"
        f'<path d="{arc_path}" fill="none" stroke="#e2e8f0" stroke-width="16" '
        f'stroke-linecap="round"/>'
        f'<path d="{arc_path}" fill="none" stroke="{colour}" stroke-width="16" '
        f'stroke-linecap="round" stroke-dasharray="{filled:.2f} {remaining + 10.0:.2f}"/>'
        f'<text x="110" y="84" text-anchor="middle" font-size="30" font-weight="700" '
        f'fill="currentColor">{clamped}</text>'
        f'<text x="110" y="102" text-anchor="middle" font-size="11" fill="#64748b">'
        f"out of 100</text>"
        f'<rect x="52" y="109" width="116" height="20" rx="10" fill="{colour}"/>'
        f'<text x="110" y="123" text-anchor="middle" font-size="11" font-weight="700" '
        f'fill="#ffffff">Grade {safe_grade}: {safe_posture}</text>'
        "</svg>"
    )


def _node_fill(
    node_id: str,
    node_type: PrincipalType,
    is_target_perm: bool,
    critical_subjects: set[str],
    high_subjects: set[str],
    bridge_nodes: set[str],
) -> tuple[str, str]:
    """Return (fill_hex, stroke_hex) matching the rendered graph legend."""
    if is_target_perm:
        return "#334155", "#0f172a"
    if node_id in bridge_nodes:
        return "#1d4ed8", "#1e3a8a"
    if node_id in critical_subjects:
        return "#b91c1c", "#7f1d1d"
    if node_id in high_subjects:
        return "#c2410c", "#7c2d12"
    if node_type == PrincipalType.SERVICE_PRINCIPAL:
        return "#1d4ed8", "#1e3a8a"
    return "#475569", "#1e293b"


def _find_clear_corridor_y(
    preferred_y: float,
    blocked_intervals: list[tuple[float, float]],
    used_lanes: list[float],
    min_y: float,
    max_y: float,
    lane_spacing: float = 16.0,
) -> float:
    """Select a horizontal corridor Y clear of intermediate node boxes and prior lanes."""
    # Sort and merge blocked Y intervals
    merged: list[tuple[float, float]] = []
    for lo, hi in sorted(blocked_intervals):
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))

    def _is_blocked(y: float) -> bool:
        return any(lo < y < hi for lo, hi in merged)

    def _conflicts_lane(y: float) -> bool:
        return any(abs(y - existing) < lane_spacing - 0.5 for existing in used_lanes)

    # Probe outward from preferred_y in fine steps
    for step in range(0, 120):
        offsets = [0.0] if step == 0 else [step * 8.0, -step * 8.0]
        for dy in offsets:
            cand = preferred_y + dy
            if cand < min_y:
                continue
            if not _is_blocked(cand) and not _conflicts_lane(cand):
                return cand

    # Fallback: strictly below all blocked boxes and max_y
    lowest_blocked = max((hi for _lo, hi in merged), default=max_y)
    cand = max(lowest_blocked + 12.0, preferred_y)
    while _conflicts_lane(cand):
        cand += lane_spacing
    return cand


def _place_pill(
    preferred_points: Sequence[tuple[float, float]],
    pill_w: float,
    pill_h: float,
    node_rects: Sequence[Rect],
    placed_pills: Sequence[Rect],
    min_x: float,
    max_x: float,
    min_y: float,
) -> tuple[float, float]:
    """Find a collision-free centre (cx, cy) for an edge label pill badge."""
    node_margin = 6.0
    pill_margin = 6.0

    def _valid(cx: float, cy: float) -> bool:
        if cx - pill_w / 2.0 < min_x or cx + pill_w / 2.0 > max_x:
            return False
        if cy - pill_h / 2.0 < min_y:
            return False
        rect: Rect = (
            cx - pill_w / 2.0,
            cy - pill_h / 2.0,
            cx + pill_w / 2.0,
            cy + pill_h / 2.0,
        )
        if any(_rects_overlap(rect, nrect, node_margin) for nrect in node_rects):
            return False
        return not any(_rects_overlap(rect, prect, pill_margin) for prect in placed_pills)

    # First try exact preferred anchor points, then vertical offsets from each
    vertical_offsets = (
        0.0,
        -12.0,
        12.0,
        -24.0,
        24.0,
        -36.0,
        36.0,
        -48.0,
        48.0,
        -64.0,
        64.0,
        -84.0,
        84.0,
        104.0,
        -104.0,
        126.0,
        148.0,
        170.0,
    )
    for dy in vertical_offsets:
        for px, py in preferred_points:
            if _valid(px, py + dy):
                return px, py + dy

    # Guaranteed fallback below all existing elements
    base_x = max(min_x + pill_w / 2.0, min(max_x - pill_w / 2.0, preferred_points[0][0]))
    lowest_y = max(
        [r[3] for r in node_rects] + [r[3] for r in placed_pills] + [min_y],
    )
    cand_y = lowest_y + pill_h / 2.0 + 12.0
    while not _valid(base_x, cand_y):
        cand_y += pill_h + 6.0
    return base_x, cand_y


def render_attack_path_svg(findings: Sequence[AuditFinding]) -> str:
    """Render a deterministic layered inline SVG attack-path and blast-radius graph."""
    raw_edges: list[PermissionEdge] = []
    seen_edge_keys: set[tuple[str, str, str, str, str]] = set()
    critical_subjects: set[str] = set()
    high_subjects: set[str] = set()

    for finding in findings:
        if finding.severity == Severity.CRITICAL:
            critical_subjects.add(finding.subject_id)
        elif finding.severity == Severity.HIGH:
            high_subjects.add(finding.subject_id)
        for edge in finding.attack_edges:
            key = (
                edge.source_id,
                edge.target_id,
                edge.edge_type.value,
                edge.permission,
                edge.evidence_ref,
            )
            if key not in seen_edge_keys:
                seen_edge_keys.add(key)
                raw_edges.append(edge)

    if not raw_edges:
        return (
            '<svg viewBox="0 0 920 120" width="100%" role="img" '
            'aria-label="No transitive escalation paths detected">'
            "<title>Attack-Path and Blast-Radius Graph</title>"
            "<desc>No transitive escalation or high-privilege attack paths were detected.</desc>"
            '<rect x="12" y="16" width="896" height="88" rx="10" fill="#f0fdf4" '
            'stroke="#15803d" stroke-width="1.5"/>'
            '<text x="460" y="56" text-anchor="middle" font-size="15" font-weight="700" '
            'fill="#166534">No Transitive Escalation or High-Privilege Attack Paths Detected</text>'
            '<text x="460" y="78" text-anchor="middle" font-size="12" fill="#15803d">'
            "All audited non-human identities and AI agent blueprints remain within clean boundaries."
            "</text></svg>"
        )

    nodes: dict[str, tuple[str, PrincipalType, bool]] = {}
    graph_links: list[tuple[str, str, str, bool]] = []
    delegation_sources: set[str] = set()
    delegation_targets: set[str] = set()
    bridge_nodes: set[str] = set()

    for edge in raw_edges:
        nodes.setdefault(edge.source_id, (edge.source_name, edge.source_type, False))
        if edge.edge_type in (EdgeType.DERIVES_FROM_BLUEPRINT, EdgeType.DELEGATES_TO_PARENT):
            nodes.setdefault(edge.target_id, (edge.target_name, edge.target_type, False))
            delegation_sources.add(edge.source_id)
            delegation_targets.add(edge.target_id)
            if edge.edge_type == EdgeType.DELEGATES_TO_PARENT:
                bridge_nodes.add(edge.target_id)
            label = (
                "DERIVES FROM"
                if edge.edge_type == EdgeType.DERIVES_FROM_BLUEPRINT
                else "DELEGATES TO"
            )
            graph_links.append((edge.source_id, edge.target_id, label, True))
        else:
            perm_node_id = f"perm::{edge.target_id}::{edge.permission}"
            perm_label = f"{edge.target_name}: {edge.permission}"
            nodes.setdefault(perm_node_id, (perm_label, PrincipalType.RESOURCE_API, True))
            if edge.edge_type == EdgeType.HAS_OAUTH_GRANT:
                label = (
                    "ALL PRINCIPALS"
                    if edge.consent_type == ConsentType.ALL_PRINCIPALS
                    else "OAUTH GRANT"
                )
            else:
                label = "APP ROLE"
            graph_links.append((edge.source_id, perm_node_id, label, edge.is_privileged))

    unique_links = sorted(set(graph_links))

    # Assign nodes to deterministic columns
    col_map: dict[str, int] = {}
    for node_id, (_label, ntype, is_perm) in nodes.items():
        if is_perm:
            col_map[node_id] = 2
        elif node_id in delegation_targets:
            col_map[node_id] = 1
        elif ntype == PrincipalType.AGENT_BLUEPRINT or node_id in delegation_sources:
            col_map[node_id] = 0
        elif ntype == PrincipalType.MANAGED_IDENTITY:
            col_map[node_id] = 1
        elif node_id in critical_subjects and node_id not in bridge_nodes:
            col_map[node_id] = 0
        else:
            col_map[node_id] = 1

    has_col1_internal = any(
        col_map[src] == 1 and col_map[tgt] == 1 for src, tgt, _lbl, _priv in unique_links
    )
    if has_col1_internal:
        for node_id in list(col_map):
            if col_map[node_id] == 2:
                col_map[node_id] = 3
            elif node_id in bridge_nodes and node_id not in delegation_sources:
                col_map[node_id] = 2

    num_cols = max(col_map.values()) + 1
    target_col = num_cols - 1

    # Topology-aware ordering within each column to minimise edge crossings:
    # - In col 0, delegation-chain entries first (top), direct-to-target entries after (bottom).
    # - In col 1, nodes receiving edges from col 0 first, standalone workloads after.
    outgoing_by_node: dict[str, list[str]] = defaultdict(list)
    incoming_by_node: dict[str, list[str]] = defaultdict(list)
    for src, tgt, _lbl, _priv in unique_links:
        outgoing_by_node[src].append(tgt)
        incoming_by_node[tgt].append(src)

    def _col_sort_key(nid: str) -> tuple[int, int, str, str]:
        col = col_map[nid]
        name = nodes[nid][0]
        if col == 0:
            has_next_col = any(col_map[t] == 1 for t in outgoing_by_node.get(nid, ()))
            return (0 if has_next_col else 1, 0, name, nid)
        if col == 1:
            has_prev_col = any(col_map[s] == 0 for s in incoming_by_node.get(nid, ()))
            has_bridge_out = any(1 < col_map[t] < target_col for t in outgoing_by_node.get(nid, ()))
            return (0 if has_prev_col else 1, 0 if has_bridge_out else 1, name, nid)
        return (0, 0, name, nid)

    columns: list[list[str]] = [[] for _ in range(num_cols)]
    for node_id in sorted(nodes, key=lambda nid: (col_map[nid], _col_sort_key(nid))):
        columns[col_map[node_id]].append(node_id)

    # Cap displayed nodes cleanly for very large tenants
    max_per_col = 14
    truncated_count = 0
    for idx in range(num_cols):
        if len(columns[idx]) > max_per_col:
            truncated_count += len(columns[idx]) - max_per_col
            columns[idx] = columns[idx][:max_per_col]

    visible_nodes = {nid for col in columns for nid in col}
    visible_links = [
        lnk for lnk in unique_links if lnk[0] in visible_nodes and lnk[1] in visible_nodes
    ]

    # Geometry constants: generous card width and inter-column gutters for zero overlap
    node_w = 266.0 if num_cols == 4 else 290.0
    col_gap = 140.0 if num_cols == 4 else 156.0
    pad_x = 28.0
    header_h = 56.0
    row_gap = 26.0
    legend_h = 56.0

    # Pre-wrap every visible node label and compute its exact box height
    node_lines: dict[str, list[str]] = {}
    node_heights: dict[str, float] = {}
    max_chars_per_line = 28 if num_cols == 4 else 32
    for nid in visible_nodes:
        label = nodes[nid][0]
        wrapped = _wrap_text(label, max_chars=max_chars_per_line)
        node_lines[nid] = wrapped
        if len(wrapped) == 1:
            node_heights[nid] = 52.0
        elif len(wrapped) == 2:
            node_heights[nid] = 64.0
        else:
            node_heights[nid] = 52.0 + (len(wrapped) - 1) * 15.0

    # Vertical placement by horizontal bands:
    # 1. Place intermediate columns (1..target_col-1) top-aligned from header_h so their
    #    chain heads align horizontally with col 0's chain heads, leaving an open corridor
    #    below intermediate nodes for direct col 0 -> target_col edges.
    positions: dict[str, tuple[float, float]] = {}

    # Place col 1..target_col-1 first
    intermediate_bottom = header_h
    for col_idx in range(1, target_col):
        col_x = pad_x + col_idx * (node_w + col_gap)
        cur_y = header_h
        for nid in columns[col_idx]:
            positions[nid] = (col_x, cur_y)
            cur_y += node_heights[nid] + row_gap
        if columns[col_idx]:
            intermediate_bottom = max(intermediate_bottom, cur_y - row_gap)

    # Place col 0: delegation-chain entries start at header_h; direct-to-target entries start
    # cleanly below intermediate_bottom (when there are intermediate nodes) so skip-edges flow
    # straight through open space without crossing intermediate cards.
    col0_x = pad_x
    cur_y = header_h
    direct_band_started = False
    for nid in columns[0]:
        connects_to_intermediate = any(
            0 < col_map[t] < target_col for t in outgoing_by_node.get(nid, ()) if t in visible_nodes
        )
        if (
            not connects_to_intermediate
            and not direct_band_started
            and intermediate_bottom > header_h
        ):
            cur_y = max(cur_y, intermediate_bottom + row_gap + 10.0)
            direct_band_started = True
        positions[nid] = (col0_x, cur_y)
        cur_y += node_heights[nid] + row_gap

    # Re-order target column by barycenter of incoming visible sources' vertical centres
    # so target cards sit close to their primary sources and edge crossings stay minimal.
    def _target_barycenter(nid: str) -> tuple[float, float, str]:
        sources = [s for s in incoming_by_node.get(nid, ()) if s in positions]
        if not sources:
            return (1e9, 0.0, nodes[nid][0])
        # Weight highest-column source slightly more so adjacent-column bridges stay straight
        weighted_y = [positions[s][1] + node_heights[s] / 2.0 for s in sources]
        avg_y = sum(weighted_y) / len(weighted_y)
        min_y_src = min(weighted_y)
        return (min_y_src, avg_y, nodes[nid][0])

    columns[target_col] = sorted(columns[target_col], key=_target_barycenter)
    tgt_col_x = pad_x + target_col * (node_w + col_gap)
    cur_y = header_h
    for nid in columns[target_col]:
        positions[nid] = (tgt_col_x, cur_y)
        cur_y += node_heights[nid] + row_gap

    # Build node bounding rectangles for collision detection
    node_rects_by_col: dict[int, list[Rect]] = defaultdict(list)
    all_node_rects: list[Rect] = []
    for col_idx, col_nodes in enumerate(columns):
        for nid in col_nodes:
            nx, ny = positions[nid]
            nh = node_heights[nid]
            rect: Rect = (nx, ny, nx + node_w, ny + nh)
            node_rects_by_col[col_idx].append(rect)
            all_node_rects.append(rect)

    # Pre-compute fan-out exit ports (right edge of source) and arrival ports (left edge of target)
    outgoing_links_map: dict[str, list[tuple[str, str, str, bool]]] = defaultdict(list)
    incoming_links_map: dict[str, list[tuple[str, str, str, bool]]] = defaultdict(list)
    for lnk in visible_links:
        outgoing_links_map[lnk[0]].append(lnk)
        incoming_links_map[lnk[1]].append(lnk)

    exit_port_y: dict[tuple[str, str, str], float] = {}
    for src_id, lnks in outgoing_links_map.items():
        ordered = sorted(lnks, key=lambda item: (positions[item[1]][1], item[1], item[2]))
        sy = positions[src_id][1]
        sh = node_heights[src_id]
        count = len(ordered)
        for idx, (_s, t_id, lbl, _p) in enumerate(ordered):
            if count == 1:
                exit_port_y[(src_id, t_id, lbl)] = sy + sh / 2.0
            else:
                span = min(sh - 18.0, (count - 1) * 12.0)
                offset = -span / 2.0 + idx * (span / (count - 1))
                exit_port_y[(src_id, t_id, lbl)] = sy + sh / 2.0 + offset

    entry_port_y: dict[tuple[str, str, str], float] = {}
    for tgt_id, lnks in incoming_links_map.items():
        ordered = sorted(lnks, key=lambda item: (positions[item[0]][1], item[0], item[2]))
        ty = positions[tgt_id][1]
        th = node_heights[tgt_id]
        count = len(ordered)
        for idx, (s_id, _t, lbl, _p) in enumerate(ordered):
            if count == 1:
                entry_port_y[(s_id, tgt_id, lbl)] = ty + th / 2.0
            else:
                span = min(th - 18.0, (count - 1) * 12.0)
                offset = -span / 2.0 + idx * (span / (count - 1))
                entry_port_y[(s_id, tgt_id, lbl)] = ty + th / 2.0 + offset

    svg_w = pad_x * 2 + num_cols * node_w + (num_cols - 1) * col_gap
    max_node_bottom = max((r[3] for r in all_node_rects), default=header_h + 60.0)

    # Route edges and place opaque pill labels deterministically without collisions
    edge_paths_svg: list[str] = []
    pill_badges_svg: list[str] = []
    placed_pills: list[Rect] = []
    used_corridor_lanes: list[float] = []

    # Process adjacent edges first, then skip-column edges ordered top-to-bottom
    ordered_links = sorted(
        visible_links,
        key=lambda item: (
            col_map[item[1]] - col_map[item[0]],
            positions[item[0]][1],
            positions[item[1]][1],
            item[2],
        ),
    )

    for src_id, tgt_id, label, is_priv in ordered_links:
        src_col = col_map[src_id]
        tgt_col = col_map[tgt_id]
        sx, _sy = positions[src_id]
        tx, _ty = positions[tgt_id]
        x1 = sx + node_w
        y1 = exit_port_y[(src_id, tgt_id, label)]
        x2 = tx - 3.0
        y2 = entry_port_y[(src_id, tgt_id, label)]

        stroke = "#b91c1c" if is_priv else "#475569"
        marker = "url(#arrow-crit)" if is_priv else "url(#arrow-std)"
        dash = ' stroke-dasharray="6,4"' if label in ("DERIVES FROM", "DELEGATES TO") else ""

        pill_h = 18.0
        pill_w = max(58.0, len(label) * 5.8 + 16.0)

        if tgt_col <= src_col + 1:
            # Adjacent column: clean cubic Bezier right through the inter-column gutter
            ctrl_dx = max(32.0, (x2 - x1) * 0.45)
            path_d = (
                f"M {x1:.1f} {y1:.1f} C {x1 + ctrl_dx:.1f} {y1:.1f}, "
                f"{x2 - ctrl_dx:.1f} {y2:.1f}, {x2:.1f} {y2:.1f}"
            )
            mid_x = (x1 + x2) / 2.0
            mid_y = (y1 + y2) / 2.0
            preferred_anchors = [
                (mid_x, mid_y),
                (x1 + (x2 - x1) * 0.44, y1 + (y2 - y1) * 0.44),
                (x1 + (x2 - x1) * 0.56, y1 + (y2 - y1) * 0.56),
            ]
        else:
            # Skip-column edge: route through a guaranteed node-free horizontal corridor
            blocked: list[tuple[float, float]] = []
            for inter_col in range(src_col + 1, tgt_col):
                for _bx1, by1, _bx2, by2 in node_rects_by_col.get(inter_col, ()):
                    blocked.append((by1 - 14.0, by2 + 14.0))

            preferred_corridor_y = y1 if abs(y1 - y2) <= 90.0 else (y1 * 0.65 + y2 * 0.35)
            lane_y = _find_clear_corridor_y(
                preferred_corridor_y,
                blocked,
                used_corridor_lanes,
                min_y=header_h - 4.0,
                max_y=max_node_bottom,
                lane_spacing=26.0,
            )
            used_corridor_lanes.append(lane_y)

            gap1_mid_x = x1 + col_gap * 0.52
            gap_last_mid_x = x2 - col_gap * 0.52
            c1_dx = (gap1_mid_x - x1) * 0.55
            c2_dx = (x2 - gap_last_mid_x) * 0.55
            path_d = (
                f"M {x1:.1f} {y1:.1f} "
                f"C {x1 + c1_dx:.1f} {y1:.1f}, {gap1_mid_x - c1_dx:.1f} {lane_y:.1f}, "
                f"{gap1_mid_x:.1f} {lane_y:.1f} "
                f"L {gap_last_mid_x:.1f} {lane_y:.1f} "
                f"C {gap_last_mid_x + c2_dx:.1f} {lane_y:.1f}, {x2 - c2_dx:.1f} {y2:.1f}, "
                f"{x2:.1f} {y2:.1f}"
            )
            # Place pill along the guaranteed-clear horizontal corridor segment
            span_len = max(1.0, gap_last_mid_x - gap1_mid_x)
            preferred_anchors = [
                (gap1_mid_x + span_len * 0.50, lane_y),
                (gap1_mid_x + span_len * 0.32, lane_y),
                (gap1_mid_x + span_len * 0.68, lane_y),
                (gap1_mid_x + span_len * 0.18, lane_y),
                (gap1_mid_x + span_len * 0.82, lane_y),
            ]

        edge_paths_svg.append(
            f'<path class="graph-edge" d="{path_d}" fill="none" stroke="{stroke}" '
            f'stroke-width="1.8"{dash} marker-end="{marker}"/>'
        )

        cx, cy = _place_pill(
            preferred_anchors,
            pill_w=pill_w,
            pill_h=pill_h,
            node_rects=all_node_rects,
            placed_pills=placed_pills,
            min_x=pad_x,
            max_x=svg_w - pad_x,
            min_y=header_h - 6.0,
        )
        pill_rect: Rect = (
            cx - pill_w / 2.0,
            cy - pill_h / 2.0,
            cx + pill_w / 2.0,
            cy + pill_h / 2.0,
        )
        placed_pills.append(pill_rect)

        pill_bg = "#fef2f2" if is_priv else "#ffffff"
        pill_badges_svg.append(
            f'<g class="edge-label">'
            f'<rect class="edge-label-pill" x="{pill_rect[0]:.1f}" y="{pill_rect[1]:.1f}" '
            f'width="{pill_w:.1f}" height="{pill_h:.1f}" rx="9" fill="{pill_bg}" '
            f'stroke="{stroke}" stroke-width="1.1"/>'
            f'<text x="{cx:.1f}" y="{cy + 3.2:.1f}" text-anchor="middle" font-size="9" '
            f'font-weight="700" fill="{stroke}">{escape(label)}</text>'
            f"</g>"
        )

    # Compute final dynamic SVG height covering every node, corridor lane, and pill badge
    max_content_bottom = max(
        [max_node_bottom]
        + [r[3] for r in placed_pills]
        + [lane + 12.0 for lane in used_corridor_lanes]
    )
    svg_h = max_content_bottom + 26.0 + legend_h

    col_titles = (
        [
            "Entry Agents & External Apps",
            "Parent Blueprints & Workloads",
            "Delegation Bridges",
            "High-Privilege Targets",
        ]
        if num_cols == 4
        else [
            "Entry Points (Agents & External Apps)",
            "Bridges & Cloud Workloads",
            "High-Privilege Targets",
        ]
    )

    parts: list[str] = [
        f'<svg viewBox="0 0 {svg_w:.0f} {svg_h:.0f}" width="100%" role="img" '
        f'aria-label="Entra AI Identity Attack-Path and Blast-Radius Graph">',
        "<title>Entra AI Identity Attack-Path and Blast-Radius Graph</title>",
        "<desc>Layered directed graph showing AI agent delegation chains, bridges, "
        "and reached Microsoft Graph high-privilege permissions.</desc>",
        "<defs>",
        '<marker id="arrow-crit" viewBox="0 0 10 10" refX="9" refY="5" '
        'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#b91c1c"/></marker>',
        '<marker id="arrow-std" viewBox="0 0 10 10" refX="9" refY="5" '
        'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#475569"/></marker>',
        "</defs>",
        f'<rect class="graph-canvas" x="0" y="0" width="{svg_w:.0f}" height="{svg_h:.0f}" '
        f'rx="10" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1"/>',
    ]

    # Column headers aligned cleanly above each column
    for col_idx, title in enumerate(col_titles[:num_cols]):
        col_x = pad_x + col_idx * (node_w + col_gap)
        cx = col_x + node_w / 2.0
        parts.append(
            f'<text x="{cx:.1f}" y="28" text-anchor="middle" font-size="12.5" '
            f'font-weight="700" fill="#1e293b">{escape(title)}</text>'
        )
        parts.append(
            f'<line x1="{col_x:.1f}" y1="38" x2="{col_x + node_w:.1f}" y2="38" '
            f'stroke="#cbd5e1" stroke-width="1.5"/>'
        )

    # Layer 1: Edges underneath nodes and pills
    parts.extend(edge_paths_svg)

    # Layer 2: Node cards (with wrapped 1 to 3 line titles and exact legend colours)
    used_fills: set[str] = set()
    for col_nodes in columns:
        for nid in col_nodes:
            label, ntype, is_perm = nodes[nid]
            x, y = positions[nid]
            nh = node_heights[nid]
            fill, stroke = _node_fill(
                nid, ntype, is_perm, critical_subjects, high_subjects, bridge_nodes
            )
            used_fills.add(fill)
            wrapped = node_lines[nid]
            sub_label = "Permission Target" if is_perm else ntype.value

            parts.append(f'<g class="graph-node-group" data-node-id="{escape(nid)}">')
            parts.append(f"<title>{escape(label)} ({escape(sub_label)})</title>")
            parts.append(
                f'<rect class="graph-node" x="{x:.1f}" y="{y:.1f}" width="{node_w:.1f}" '
                f'height="{nh:.1f}" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="1.4"/>'
            )

            if len(wrapped) == 1:
                parts.append(
                    f'<text x="{x + 12:.1f}" y="{y + 23:.1f}" font-size="12" '
                    f'font-weight="700" fill="#ffffff">{escape(wrapped[0])}</text>'
                )
                sub_y = y + 40.0
            else:
                line_y = y + 19.0
                for line_idx, text_line in enumerate(wrapped):
                    # Slightly compact font size only for extra-long dotted permission names
                    font_size = "11" if (is_perm and line_idx > 0 and len(text_line) > 30) else "12"
                    parts.append(
                        f'<text x="{x + 12:.1f}" y="{line_y:.1f}" font-size="{font_size}" '
                        f'font-weight="700" fill="#ffffff">{escape(text_line)}</text>'
                    )
                    line_y += 15.0
                sub_y = line_y + 1.0

            parts.append(
                f'<text x="{x + 12:.1f}" y="{sub_y:.1f}" font-size="10" '
                f'fill="#e2e8f0">{escape(sub_label)}</text>'
            )
            parts.append("</g>")

    # Layer 3: Opaque edge label pill badges on top of edge lines (never overlapping nodes)
    parts.extend(pill_badges_svg)

    # Legend bar (only rendered swatches matching actual node colours)
    legend_top = svg_h - legend_h + 6.0
    parts.append(
        f'<line x1="{pad_x:.1f}" y1="{legend_top:.1f}" x2="{svg_w - pad_x:.1f}" '
        f'y2="{legend_top:.1f}" stroke="#e2e8f0" stroke-width="1"/>'
    )
    ly = legend_top + 16.0
    legend_items = [(swatch, text) for swatch, text in LEGEND_PALETTE if swatch in used_fills]
    lx = float(pad_x)
    for swatch, text in legend_items:
        parts.append(
            f'<rect class="legend-swatch" x="{lx:.1f}" y="{ly:.1f}" width="13" height="13" '
            f'rx="3" fill="{swatch}"/>'
        )
        parts.append(
            f'<text x="{lx + 20:.1f}" y="{ly + 10.5:.1f}" font-size="11" '
            f'font-weight="600" fill="#334155">{escape(text)}</text>'
        )
        lx += max(165.0, len(text) * 7.2 + 44.0)

    if truncated_count > 0:
        parts.append(
            f'<text x="{svg_w - pad_x:.1f}" y="{ly + 10.5:.1f}" text-anchor="end" font-size="11" '
            f'fill="#64748b">+{truncated_count} additional nodes omitted for readability</text>'
        )

    parts.append("</svg>")
    return "".join(parts)
