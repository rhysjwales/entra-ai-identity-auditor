"""SVG blast-radius graph geometry, legibility, and legend-colour tests."""

import xml.etree.ElementTree as ET

from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.models.enums import ConsentType, EdgeType, PrincipalType, RiskCategory, Severity
from entra_ai_audit.models.findings import AuditFinding
from entra_ai_audit.models.permissions import PermissionEdge
from entra_ai_audit.models.snapshot import TenantSnapshot
from entra_ai_audit.reporting.svg_graph import render_attack_path_svg

Rect = tuple[float, float, float, float]


def _rect_from_elem(elem: ET.Element) -> Rect:
    x = float(elem.attrib["x"])
    y = float(elem.attrib["y"])
    w = float(elem.attrib["width"])
    h = float(elem.attrib["height"])
    return (x, y, x + w, y + h)


def _overlaps(a: Rect, b: Rect) -> bool:
    return not (a[2] <= b[0] or b[2] <= a[0] or a[3] <= b[1] or b[3] <= a[1])


def _assert_clean_svg_geometry(svg_text: str) -> ET.Element:
    root = ET.fromstring(svg_text)
    viewbox = [float(v) for v in root.attrib["viewBox"].split()]
    vb_w, vb_h = viewbox[2], viewbox[3]

    node_rects: list[tuple[str, Rect]] = []
    for group in root.iter("g"):
        if group.attrib.get("class") == "graph-node-group":
            nid = group.attrib.get("data-node-id", "")
            for rect in group.findall("rect"):
                if rect.attrib.get("class") == "graph-node":
                    node_rects.append((nid, _rect_from_elem(rect)))

    pill_rects: list[Rect] = []
    for rect in root.iter("rect"):
        if rect.attrib.get("class") == "edge-label-pill":
            pill_rects.append(_rect_from_elem(rect))

    assert len(node_rects) > 0, "Expected at least one rendered node rectangle"
    assert len(pill_rects) > 0, "Expected at least one rendered edge label pill"

    # 1. All node rectangles and pill rectangles fit cleanly within viewBox
    for nid, nrect in node_rects:
        assert nrect[0] >= 0 and nrect[1] >= 0, f"Node {nid} out of top-left bounds: {nrect}"
        assert nrect[2] <= vb_w and nrect[3] <= vb_h, f"Node {nid} out of viewBox: {nrect}"
    for prect in pill_rects:
        assert prect[0] >= 0 and prect[1] >= 0, f"Pill out of top-left bounds: {prect}"
        assert prect[2] <= vb_w and prect[3] <= vb_h, f"Pill out of viewBox: {prect}"

    # 2. Zero node-node bounding-box overlap
    for i in range(len(node_rects)):
        for j in range(i + 1, len(node_rects)):
            id_a, rect_a = node_rects[i]
            id_b, rect_b = node_rects[j]
            assert not _overlaps(rect_a, rect_b), (
                f"Node boxes overlap: {id_a} {rect_a} vs {id_b} {rect_b}"
            )

    # 3. Zero pill-pill bounding-box overlap
    for i in range(len(pill_rects)):
        for j in range(i + 1, len(pill_rects)):
            assert not _overlaps(pill_rects[i], pill_rects[j]), (
                f"Edge label pills overlap: {pill_rects[i]} vs {pill_rects[j]}"
            )

    # 4. Zero pill-node bounding-box overlap
    for prect in pill_rects:
        for nid, nrect in node_rects:
            assert not _overlaps(prect, nrect), (
                f"Edge label pill {prect} overlaps node {nid} {nrect}"
            )

    return root


def test_demo_svg_graph_has_zero_overlaps_full_names_and_matching_legend(
    demo_snapshot: TenantSnapshot,
) -> None:
    report = run_audit(demo_snapshot)
    svg = render_attack_path_svg(report.findings)
    root = _assert_clean_svg_geometry(svg)

    # No "..." ellipsis truncation inside any rendered node text
    all_node_texts: list[str] = []
    node_fills_by_id: dict[str, str] = {}
    for group in root.iter("g"):
        if group.attrib.get("class") == "graph-node-group":
            nid = group.attrib["data-node-id"]
            rect = group.find("rect")
            assert rect is not None
            node_fills_by_id[nid] = rect.attrib["fill"]
            texts = [t.text or "" for t in group.findall("text")]
            joined = " ".join(texts)
            assert "..." not in joined, f"Node text truncated with ellipsis: {joined}"
            all_node_texts.append(joined)

    combined = "\n".join(all_node_texts)
    for expected_name in (
        "Autonomous Procurement Agent",
        "Invoice Triage Copilot Blueprint",
        "Parent Automation Hub SP",
        "Cymru Cloud Widgets Connector",
        "Legacy ERP Directory Sync",
        "Shadow Support Triage Agent",
        "Data Warehouse Pipeline MI",
        "RoleManagement.ReadWrite.Directory",
        "Application.ReadWrite.All",
        "Directory.ReadWrite.All",
        "Mail.ReadWrite",
    ):
        assert expected_name in combined, f"Expected full entity/permission name '{expected_name}'"

    # Delegation-bridge Service Principal ("Parent Automation Hub SP") must be blue (#1d4ed8)
    assert node_fills_by_id["20000000-0000-4000-8000-000000000002"] == "#1d4ed8"

    # Nested group escalation chain must read strictly left to right
    node_x_by_text: list[tuple[str, float]] = []
    for group in root.iter("g"):
        if group.attrib.get("class") == "graph-node-group":
            rect = group.find("rect")
            assert rect is not None
            joined = " ".join(t.text or "" for t in group.findall("text"))
            node_x_by_text.append((joined, float(rect.attrib["x"])))

    chain_labels = (
        "External Freight Contractor",
        "SG-Hybrid-IT-Support",
        "SG-Role-AppAdmins",
        "Application Administrator",
    )
    chain_xs: list[float] = []
    for label in chain_labels:
        matches = [x for txt, x in node_x_by_text if label in txt]
        assert matches, f"Expected nested group chain node '{label}' in SVG graph"
        chain_xs.append(matches[0])
    assert chain_xs == sorted(chain_xs) and len(set(chain_xs)) == len(chain_xs), (
        f"Nested group chain must read strictly left to right, got x positions: {chain_xs}"
    )

    # Legend swatches must match actual rendered node fill colours 1-to-1
    legend_fills = {
        rect.attrib["fill"]
        for rect in root.iter("rect")
        if rect.attrib.get("class") == "legend-swatch"
    }
    rendered_fills = set(node_fills_by_id.values())
    assert legend_fills == rendered_fills


def test_dense_synthetic_svg_graph_maintains_zero_overlaps() -> None:
    """Verify collision avoidance holds on a denser fan-out graph."""
    edges: list[PermissionEdge] = []
    for idx in range(6):
        edges.append(
            PermissionEdge(
                source_id=f"sp-{idx}",
                source_name=f"External Partner Integration App {idx}",
                source_type=PrincipalType.SERVICE_PRINCIPAL,
                target_id="res-graph",
                target_name="Microsoft Graph",
                target_type=PrincipalType.RESOURCE_API,
                edge_type=EdgeType.HAS_OAUTH_GRANT,
                permission=f"Sensitive.Scope.{idx}",
                is_privileged=idx % 2 == 0,
                consent_type=ConsentType.ALL_PRINCIPALS,
                evidence_ref=f"grant-{idx}",
            )
        )
    finding = AuditFinding(
        finding_id="FND-NHI-002-dense",
        rule_id="NHI-002",
        title="Dense OAuth Fan-Out",
        severity=Severity.CRITICAL,
        category=RiskCategory.PRIVILEGE_CONSENT,
        subject_id="sp-0",
        subject_name="External Partner Integration App 0",
        subject_type=PrincipalType.SERVICE_PRINCIPAL,
        summary="Dense test graph.",
        remediation_id="REM-002",
        attack_edges=tuple(edges),
    )

    svg = render_attack_path_svg([finding])
    _assert_clean_svg_geometry(svg)
