"""Tests for v2 modular pack engine, --packs CLI validation, bounded scoring, and diff packs."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from entra_ai_audit.cli import app
from entra_ai_audit.engine.diff import compute_diff
from entra_ai_audit.engine.packs import PACK_ORDER, PACK_REGISTRY, parse_packs
from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.engine.scoring import (
    calculate_diminishing_pack_score,
    calculate_risk_summary,
)
from entra_ai_audit.ingest.loader import load_demo_snapshot, load_remediated_snapshot, load_snapshot
from entra_ai_audit.models.enums import PrincipalType, RiskCategory, Severity
from entra_ai_audit.models.findings import AuditFinding
from entra_ai_audit.models.snapshot import TenantSnapshot

runner = CliRunner()


def test_parse_packs_valid_and_invalid() -> None:
    assert parse_packs(None) == PACK_ORDER
    assert parse_packs("all") == PACK_ORDER
    assert parse_packs("nhi") == ("nhi",)
    assert parse_packs("ca, groups, nhi") == ("nhi", "groups", "ca")
    assert parse_packs("pim,all") == PACK_ORDER

    with pytest.raises(ValueError, match="Unsupported pack"):
        parse_packs("nhi,bogus")
    with pytest.raises(ValueError, match="At least one hygiene pack"):
        parse_packs(" , ")


def test_cli_invalid_packs_exits_with_clear_error(tmp_path: Path) -> None:
    res_scan = runner.invoke(
        app,
        ["scan", "--demo", "--packs", "nhi,invalid_pack", "--out", str(tmp_path / "s1")],
    )
    assert res_scan.exit_code == 1
    assert "Unsupported pack" in res_scan.output

    res_diff = runner.invoke(
        app,
        ["diff", "--demo", "--packs", "unknown", "--out", str(tmp_path / "d1")],
    )
    assert res_diff.exit_code == 1
    assert "Unsupported pack" in res_diff.output

    # Generate valid findings.json then pass invalid --packs to remediate
    demo_out = tmp_path / "valid-demo"
    assert (
        runner.invoke(
            app, ["scan", "--demo", "--packs", "all", "--out", str(demo_out), "--format", "json"]
        ).exit_code
        == 0
    )
    res_rem = runner.invoke(
        app,
        [
            "remediate",
            "--findings",
            str(demo_out / "findings.json"),
            "--out",
            str(tmp_path / "r1"),
            "--packs",
            "nope",
        ],
    )
    assert res_rem.exit_code == 1
    assert "Unsupported pack" in res_rem.output


def test_enabling_more_packs_does_not_inflate_score() -> None:
    demo = load_demo_snapshot()
    # Strip groups/pim/ca findings by replacing with clean remediated v2 sections
    rem = load_remediated_snapshot()
    mixed = demo.model_copy(
        update={
            "groups": rem.groups,
            "role_assignments": rem.role_assignments,
            "role_policies": rem.role_policies,
            "conditional_access_policies": rem.conditional_access_policies,
            "auth_methods": rem.auth_methods,
            "users": rem.users,
        }
    )

    nhi_only = run_audit(mixed, packs="nhi")
    all_packs = run_audit(mixed, packs="all")

    assert nhi_only.risk_summary.risk_score == 98
    assert nhi_only.risk_summary.v1_nhi_score == 98
    # Clean groups/pim/ca packs bring weighted composite score DOWN rather than inflating it
    assert all_packs.risk_summary.risk_score < nhi_only.risk_summary.risk_score
    assert all_packs.risk_summary.risk_score == round(0.35 * 98)
    assert all_packs.risk_summary.v1_nhi_score == 98


def test_diminishing_returns_prevents_single_rule_saturation() -> None:
    findings = [
        AuditFinding(
            finding_id=f"FND-GRP-003-{i:04d}",
            rule_id="GRP-003",
            title="Ownerless or Stale Privileged Security Group",
            severity=Severity.MEDIUM,
            category=RiskCategory.GROUP_HYBRID_GOVERNANCE,
            subject_id=f"grp-{i}",
            subject_name=f"Group {i}",
            subject_type=PrincipalType.SECURITY_GROUP,
            summary="Stale group.",
            remediation_id="REM-GRP-003",
        )
        for i in range(50)
    ]
    score = calculate_diminishing_pack_score(findings)
    assert 12 <= score <= 22  # Capped at MEDIUM rule cap (22), never saturates pack to 100


def test_packs_with_zero_evaluated_rules_excluded_from_average(
    demo_snapshot: TenantSnapshot,
) -> None:
    # Remove v2 collections and disable P2/Workload ID to test exclusion of unevaluated packs
    v1_like = demo_snapshot.model_copy(
        update={
            "metadata": demo_snapshot.metadata.model_copy(
                update={
                    "entra_p2_enabled": False,
                    "workload_id_premium_enabled": False,
                    "security_defaults_enabled": None,
                    "collection_status": {},
                }
            ),
            "users": tuple(
                u.model_copy(update={"is_break_glass": False}) for u in demo_snapshot.users
            ),
            "groups": (),
            "role_assignments": (),
            "role_policies": (),
            "conditional_access_policies": (),
            "auth_methods": (),
        }
    )
    report = run_audit(v1_like, packs="all")
    assert report.risk_summary.evaluated_packs == ("nhi",)
    assert report.risk_summary.risk_score == 98
    assert report.risk_summary.v1_nhi_score == 98
    # PIM-002 and CA-003 reported as NOT_EVALUATED licence_required
    not_eval_ids = {c.rule_id for c in report.not_evaluated_checks}
    assert {"PIM-002", "CA-003"}.issubset(not_eval_ids)


def test_v1_offline_snapshot_directory_still_loads_cleanly(tmp_path: Path) -> None:
    snap_dir = tmp_path / "v1-snap"
    snap_dir.mkdir()
    (snap_dir / "tenant_metadata.json").write_text(
        json.dumps(
            {
                "tenant_id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                "tenant_display_name": "Legacy V1 Tenant Ltd",
                "primary_domain": "legacyv1.example",
                "as_of_date": "2026-06-15T00:00:00Z",
                "source_mode": "offline_snapshot",
                "schema_version": "1.0.0",
            }
        ),
        encoding="utf-8",
    )
    for name in (
        "users.json",
        "service_principals.json",
        "managed_identities.json",
        "agent_blueprints.json",
        "oauth2_permission_grants.json",
        "app_role_assignments.json",
    ):
        (snap_dir / name).write_text("[]", encoding="utf-8")

    loaded = load_snapshot(snap_dir)
    assert loaded.groups == ()
    assert loaded.role_assignments == ()
    assert loaded.conditional_access_policies == ()
    assert loaded.metadata.security_defaults_enabled is None

    report = run_audit(loaded)
    assert report.risk_summary.risk_score == 0
    assert report.risk_summary.evaluated_packs == ("nhi",)


def test_diff_compares_intersection_of_evaluated_packs() -> None:
    demo = load_demo_snapshot()
    rem = load_remediated_snapshot()

    base_all = run_audit(demo, packs="all")
    cur_nhi_pim = run_audit(rem, packs="nhi,pim")

    diff = compute_diff(base_all, cur_nhi_pim)
    assert diff.compared_packs == ("nhi", "pim")
    assert [pd.pack_id for pd in diff.pack_deltas] == ["nhi", "pim"]
    assert all(pd.pack_id in {"nhi", "pim"} for pd in diff.pack_deltas)
    # Composite baseline over nhi (98 * 0.35) + pim (100 * 0.25) normalised by 0.60
    expected_base = round((0.35 * 98 + 0.25 * 100) / 0.60)
    expected_cur = round((0.35 * 9 + 0.25 * 0) / 0.60)
    assert diff.baseline_risk_score == expected_base
    assert diff.current_risk_score == expected_cur


def test_cli_scan_demo_and_remediate_packs_filtering(tmp_path: Path) -> None:
    scan_out = tmp_path / "scan-demo"
    res = runner.invoke(
        app,
        ["scan", "--demo", "--packs", "groups,pim", "--out", str(scan_out), "--format", "json"],
    )
    assert res.exit_code == 0, res.output
    data = json.loads((scan_out / "findings.json").read_text(encoding="utf-8"))
    assert data["enabled_packs"] == ["groups", "pim"]
    assert set(data["risk_summary"]["evaluated_packs"]) == {"groups", "pim"}
    assert all(f["rule_id"].startswith(("GRP-", "PIM-")) for f in data["findings"])

    rem_out = tmp_path / "rem-pim"
    res_rem = runner.invoke(
        app,
        [
            "remediate",
            "--findings",
            str(scan_out / "findings.json"),
            "--packs",
            "pim",
            "--out",
            str(rem_out),
        ],
    )
    assert res_rem.exit_code == 0, res_rem.output
    scripts = sorted(rem_out.glob("*.ps1"))
    assert len(scripts) == 5
    assert all("REM-PIM-" in s.name for s in scripts)


def test_pack_registry_weights_sum_to_one() -> None:
    total_weight = sum(PACK_REGISTRY[p].weight for p in PACK_ORDER)
    assert total_weight == pytest.approx(1.0)
    summary = calculate_risk_summary([])
    assert summary.risk_score == 0
