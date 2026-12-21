"""Pure-Python deterministic inline SVG renderers for risk gauge and attack-path graphs."""

import math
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


def _truncate(text: str, max_len: int = 28) -> str:
    if len(text) <= max_len:
        return text
    return f"{text[: max_len - 3]}..."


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
    """Return (fill_hex, stroke_hex) for a graph node."""
    if is_target_perm:
        return "#334155", "#0f172a"
    if node_id in critical_subjects:
        return "#b91c1c", "#7f1d1d"
    if node_id in high_subjects:
        return "#c2410c", "#7c2d12"
    if node_id in bridge_nodes or node_type == PrincipalType.SERVICE_PRINCIPAL:
        return "#1d4ed8", "#1e3a8a"
    return "#475569", "#1e293b"


def render_attack_path_svg(findings: Sequence[AuditFinding]) -> str:
    """Render a deterministic layered inline SVG attack-path and blast-radius graph."""
    # Gather unique attack edges from relevant findings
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

    # Split edges into delegation edges and permission terminal edges.
    # Terminal permission nodes are keyed as (resource_id, permission) so distinct
    # high-privilege permissions remain legible in the rightmost column.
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
                "DERIVES_FROM"
                if edge.edge_type == EdgeType.DERIVES_FROM_BLUEPRINT
                else "DELEGATES_TO"
            )
            graph_links.append((edge.source_id, edge.target_id, label, True))
        else:
            perm_node_id = f"perm::{edge.target_id}::{edge.permission}"
            perm_label = f"{edge.target_name}: {edge.permission}"
            nodes.setdefault(perm_node_id, (perm_label, PrincipalType.RESOURCE_API, True))
            if edge.edge_type == EdgeType.HAS_OAUTH_GRANT:
                label = (
                    "ALL_PRINCIPALS"
                    if edge.consent_type == ConsentType.ALL_PRINCIPALS
                    else "OAUTH_GRANT"
                )
            else:
                label = "APP_ROLE"
            graph_links.append((edge.source_id, perm_node_id, label, edge.is_privileged))

    # Deduplicate rendered links deterministically
    unique_links = sorted(set(graph_links))

    # Assign nodes to deterministic columns (0: Entry, 1: Intermediate/Workloads, 2: Targets)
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

    # If a link connects two nodes in column 1 (e.g. Blueprint -> Parent SP),
    # expand cleanly to 4 columns by shifting pure bridge targets to column 2 and permissions to 3.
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
    columns: list[list[str]] = [[] for _ in range(num_cols)]
    for node_id in sorted(nodes, key=lambda nid: (col_map[nid], nodes[nid][0], nid)):
        columns[col_map[node_id]].append(node_id)

    # Cap displayed nodes cleanly for very large tenants (e.g. 500-entity scale tests)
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

    # Geometry constants
    node_w = 205 if num_cols == 4 else 240
    node_h = 40
    col_gap = 58 if num_cols == 4 else 90
    pad_x = 24
    header_h = 44
    row_gap = 20
    legend_h = 50

    max_rows = max((len(col) for col in columns), default=1)
    svg_w = pad_x * 2 + num_cols * node_w + (num_cols - 1) * col_gap
    body_h = max_rows * node_h + max(0, max_rows - 1) * row_gap
    svg_h = header_h + body_h + legend_h + 24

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

    positions: dict[str, tuple[float, float]] = {}
    for col_idx, col_nodes in enumerate(columns):
        col_x = float(pad_x + col_idx * (node_w + col_gap))
        col_total_h = len(col_nodes) * node_h + max(0, len(col_nodes) - 1) * row_gap
        start_y = header_h + (body_h - col_total_h) / 2.0
        for row_idx, nid in enumerate(col_nodes):
            row_y = start_y + row_idx * (node_h + row_gap)
            positions[nid] = (col_x, row_y)

    parts: list[str] = [
        f'<svg viewBox="0 0 {svg_w} {svg_h}" width="100%" role="img" '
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
        f'<rect x="0" y="0" width="{svg_w}" height="{svg_h}" rx="10" fill="#f8fafc" '
        f'stroke="#cbd5e1" stroke-width="1"/>',
    ]

    # Column headers
    for col_idx, title in enumerate(col_titles[:num_cols]):
        cx = pad_x + col_idx * (node_w + col_gap) + node_w / 2.0
        parts.append(
            f'<text x="{cx:.1f}" y="26" text-anchor="middle" font-size="11" '
            f'font-weight="700" fill="#334155">{escape(title)}</text>'
        )

    # Render edges underneath nodes
    for src_id, tgt_id, label, is_priv in visible_links:
        sx, sy = positions[src_id]
        tx, ty = positions[tgt_id]
        x1 = sx + node_w
        y1 = sy + node_h / 2.0
        x2 = tx - 2
        y2 = ty + node_h / 2.0
        ctrl_dx = max(24.0, (x2 - x1) * 0.45)
        stroke = "#b91c1c" if is_priv else "#475569"
        marker = "url(#arrow-crit)" if is_priv else "url(#arrow-std)"
        dash = ' stroke-dasharray="5,3"' if label in ("DERIVES_FROM", "DELEGATES_TO") else ""
        parts.append(
            f'<path d="M {x1:.1f} {y1:.1f} C {x1 + ctrl_dx:.1f} {y1:.1f}, '
            f'{x2 - ctrl_dx:.1f} {y2:.1f}, {x2:.1f} {y2:.1f}" fill="none" '
            f'stroke="{stroke}" stroke-width="1.8"{dash} marker-end="{marker}"/>'
        )
        mid_x = (x1 + x2) / 2.0
        mid_y = (y1 + y2) / 2.0 - 5.0
        parts.append(
            f'<text x="{mid_x:.1f}" y="{mid_y:.1f}" text-anchor="middle" '
            f'font-size="9" font-weight="600" fill="{stroke}">{escape(label)}</text>'
        )

    # Render nodes
    for col_nodes in columns:
        for nid in col_nodes:
            label, ntype, is_perm = nodes[nid]
            x, y = positions[nid]
            fill, stroke = _node_fill(
                nid, ntype, is_perm, critical_subjects, high_subjects, bridge_nodes
            )
            short_label = _truncate(label, 27 if num_cols == 4 else 32)
            sub_label = "Permission Target" if is_perm else ntype.value
            parts.append("<g>")
            parts.append(f"<title>{escape(label)} ({escape(sub_label)})</title>")
            parts.append(
                f'<rect x="{x:.1f}" y="{y:.1f}" width="{node_w}" height="{node_h}" '
                f'rx="8" fill="{fill}" stroke="{stroke}" stroke-width="1.2"/>'
            )
            parts.append(
                f'<text x="{x + 10:.1f}" y="{y + 17:.1f}" font-size="11" '
                f'font-weight="700" fill="#ffffff">{escape(short_label)}</text>'
            )
            parts.append(
                f'<text x="{x + 10:.1f}" y="{y + 31:.1f}" font-size="9" '
                f'fill="#e2e8f0">{escape(sub_label)}</text>'
            )
            parts.append("</g>")

    # Legend bar
    ly = svg_h - legend_h + 14
    legend_items = [
        ("#b91c1c", "Critical Subject"),
        ("#c2410c", "High-Risk Subject"),
        ("#1d4ed8", "Delegation Bridge / SP"),
        ("#334155", "High-Privilege Permission"),
    ]
    lx = float(pad_x)
    for swatch, text in legend_items:
        parts.append(f'<rect x="{lx:.1f}" y="{ly}" width="12" height="12" rx="3" fill="{swatch}"/>')
        parts.append(
            f'<text x="{lx + 18:.1f}" y="{ly + 10}" font-size="10" fill="#334155">'
            f"{escape(text)}</text>"
        )
        lx += 165.0

    if truncated_count > 0:
        parts.append(
            f'<text x="{svg_w - pad_x}" y="{ly + 10}" text-anchor="end" font-size="10" '
            f'fill="#64748b">+{truncated_count} additional nodes omitted for readability</text>'
        )

    parts.append("</svg>")
    return "".join(parts)
