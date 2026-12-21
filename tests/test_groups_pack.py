"""Unit and integration tests for AD & Entra Groups pack (GRP-001 to GRP-004) and topological SVG."""

import time
import xml.etree.ElementTree as ET
from datetime import timedelta
from pathlib import Path

from entra_ai_audit.engine.graph_builder import build_permission_graph
from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.engine.traversal import find_nested_group_privilege_paths
from entra_ai_audit.models.entities import HumanUser, SecurityGroup, ServicePrincipal
from entra_ai_audit.models.enums import PrincipalType
from entra_ai_audit.models.permissions import AppRoleAssignment
from entra_ai_audit.models.snapshot import TenantMetadata, TenantSnapshot
from entra_ai_audit.remediation.generator import generate_remediations
from entra_ai_audit.reporting.json_renderer import write_json_report
from entra_ai_audit.reporting.svg_graph import render_attack_path_svg

from .conftest import ACTIVE_USER_ID, AS_OF, DISABLED_USER_ID, GRAPH_ID


def test_grp_001_nested_group_escalation_cycle_safe_and_svg_left_to_right(
    base_metadata: TenantMetadata,
    base_users: tuple[HumanUser, HumanUser],
) -> None:
    guest = HumanUser(
        id="u-guest",
        user_principal_name="guest.ops@partner.example",
        display_name="Guest Logistics Partner",
        user_type="Guest",
    )
    # 3-hop chain with a cycle back to g1: guest -> g1 -> g2 -> g3 -> Global Administrator
    g1 = SecurityGroup(
        id="g1",
        display_name="SG-Tier3-Vendors",
        member_ids=("u-guest", "g3"),  # cyclic back-edge g3 -> g1
        owner_ids=(ACTIVE_USER_ID,),
        last_activity_date_time=AS_OF - timedelta(days=5),
    )
    g2 = SecurityGroup(
        id="g2",
        display_name="SG-Tier2-OpsSupport",
        member_ids=("g1",),
        owner_ids=(ACTIVE_USER_ID,),
        last_activity_date_time=AS_OF - timedelta(days=5),
    )
    g3 = SecurityGroup(
        id="g3",
        display_name="SG-Tier1-RoleAdmins",
        is_role_assignable=True,
        member_ids=("g2",),
        owner_ids=(ACTIVE_USER_ID,),
        assigned_roles=("Privileged Role Administrator",),
        last_activity_date_time=AS_OF - timedelta(days=5),
    )
    snapshot = TenantSnapshot(
        metadata=base_metadata,
        users=(*base_users, guest),
        groups=(g1, g2, g3),
    )

    report = run_audit(snapshot, packs="groups")
    grp001 = [f for f in report.findings if f.rule_id == "GRP-001"]
    assert len(grp001) == 1
    assert grp001[0].subject_id == "u-guest"
    assert grp001[0].evidence["group_hops"] == 3
    assert grp001[0].evidence["reached_privileges"] == ["Privileged Role Administrator"]

    # Verify SVG renders the 3-hop chain strictly left-to-right without overlaps
    svg = render_attack_path_svg(grp001)
    root = ET.fromstring(svg)
    x_by_id: dict[str, float] = {}
    for g in root.iter("g"):
        if g.attrib.get("class") == "graph-node-group":
            nid = g.attrib["data-node-id"]
            rect = g.find("rect")
            assert rect is not None
            x_by_id[nid] = float(rect.attrib["x"])

    assert x_by_id["u-guest"] < x_by_id["g1"] < x_by_id["g2"] < x_by_id["g3"]


def test_dense_cyclic_group_graph_bfs_stays_linear_and_fast(
    base_metadata: TenantMetadata,
) -> None:
    # Build a dense 60-group cyclic clique graph where simple-path BFS would blow up exponentially
    user = HumanUser(
        id="u-start",
        user_principal_name="user.start@severnvalleylogistics.example",
        display_name="Start User",
    )
    groups: list[SecurityGroup] = []
    for i in range(60):
        # Each group contains 8 neighbour groups creating massive cycle density
        neighbours = tuple(f"grp-{(i + step) % 60:03d}" for step in range(1, 9))
        members = ("u-start", *neighbours) if i == 0 else neighbours
        roles = ("Global Administrator",) if i == 59 else ()
        groups.append(
            SecurityGroup(
                id=f"grp-{i:03d}",
                display_name=f"Dense Group {i:03d}",
                member_ids=members,
                assigned_roles=roles,
            )
        )
    snap = TenantSnapshot(metadata=base_metadata, users=(user,), groups=tuple(groups))
    adj = build_permission_graph(snap)

    start = time.perf_counter()
    paths = find_nested_group_privilege_paths("u-start", adj, min_group_hops=2, max_depth=6)
    elapsed = time.perf_counter() - start
    assert elapsed < 0.25, f"Dense cyclic group BFS took {elapsed:.3f}s"
    assert len(paths) == 1


def test_grp_002_hybrid_synced_group_and_remediation_refuses_graph_mutation(
    tmp_path: Path,
    base_metadata: TenantMetadata,
    base_users: tuple[HumanUser, HumanUser],
) -> None:
    synced = SecurityGroup(
        id="g-hybrid",
        display_name="AD-Synced-CloudAdmins",
        on_premises_sync_enabled=True,
        on_premises_sam_account_name="AD-CloudAdmins",
        owner_ids=(ACTIVE_USER_ID,),
        assigned_roles=("Cloud Application Administrator",),
        last_activity_date_time=AS_OF - timedelta(days=2),
    )
    cloud_clean = SecurityGroup(
        id="g-cloud",
        display_name="Cloud-Native-Admins",
        on_premises_sync_enabled=False,
        owner_ids=(ACTIVE_USER_ID,),
        assigned_roles=("Cloud Application Administrator",),
        last_activity_date_time=AS_OF - timedelta(days=2),
    )
    snap = TenantSnapshot(metadata=base_metadata, users=base_users, groups=(synced, cloud_clean))
    report = run_audit(snap, packs="groups")

    grp002 = [f for f in report.findings if f.rule_id == "GRP-002"]
    assert len(grp002) == 1
    assert grp002[0].subject_id == "g-hybrid"

    findings_path = write_json_report(report, tmp_path / "findings.json")
    rem = generate_remediations(findings_path, tmp_path / "rem", rule_filter="GRP-002")
    assert len(rem.scripts) == 1
    script_text = rem.scripts[0].path.read_text(encoding="utf-8")
    assert "REFUSING GRAPH MUTATION" in script_text
    assert "Remove-ADGroupMember" in script_text
    assert "AD-CloudAdmins" in script_text


def test_grp_003_ownerless_or_stale_and_grp_004_risky_dynamic_rule(
    base_metadata: TenantMetadata,
    graph_resource_sp: ServicePrincipal,
    base_users: tuple[HumanUser, HumanUser],
) -> None:
    sens_sp = ServicePrincipal(
        id="sp-sens",
        app_id="app-sens",
        display_name="ERP Connector",
        owner_ids=(ACTIVE_USER_ID,),
    )
    sens_role = AppRoleAssignment(
        id="ar-sens",
        principal_id="sp-sens",
        principal_type=PrincipalType.SERVICE_PRINCIPAL,
        resource_id=GRAPH_ID,
        app_role_id="r1",
        app_role_value="Directory.ReadWrite.All",
    )
    ownerless_grp = SecurityGroup(
        id="g-ownerless",
        display_name="SG-Ownerless-Role",
        is_role_assignable=True,
        owner_ids=(DISABLED_USER_ID,),
        last_activity_date_time=AS_OF - timedelta(days=120),
    )
    risky_dyn = SecurityGroup(
        id="g-dyn-bad",
        display_name="SG-Dyn-Bad",
        is_dynamic=True,
        membership_rule="(user.mail -startsWith 'ops')",
        membership_rule_processing_state="Paused",
        owner_ids=(ACTIVE_USER_ID,),
        assigned_app_ids=("sp-sens",),
        last_activity_date_time=AS_OF - timedelta(days=1),
    )
    clean_dyn = SecurityGroup(
        id="g-dyn-good",
        display_name="SG-Dyn-Good",
        is_dynamic=True,
        membership_rule="(user.userType -eq 'Member') and (user.department -eq 'Security')",
        membership_rule_processing_state="On",
        owner_ids=(ACTIVE_USER_ID,),
        assigned_app_ids=("sp-sens",),
        last_activity_date_time=AS_OF - timedelta(days=1),
    )
    snap = TenantSnapshot(
        metadata=base_metadata,
        users=base_users,
        service_principals=(graph_resource_sp, sens_sp),
        app_role_assignments=(sens_role,),
        groups=(ownerless_grp, risky_dyn, clean_dyn),
    )
    report = run_audit(snap, packs="groups")
    by_rule = {f.rule_id: [x.subject_id for x in report.findings if x.rule_id == f.rule_id] for f in report.findings}
    assert by_rule["GRP-003"] == ["g-ownerless"]
    assert by_rule["GRP-004"] == ["g-dyn-bad"]
