"""Unit and integration tests for Conditional Access & Auth Hygiene pack (CA-001 to CA-003)."""

from pathlib import Path

from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.mappings import CYBER_ESSENTIALS_FRAMEWORK_NAME
from entra_ai_audit.models.entities import (
    ConditionalAccessPolicy,
    HumanUser,
    ServicePrincipal,
    UserAuthMethodSummary,
)
from entra_ai_audit.models.enums import (
    CheckStatus,
    ConditionalAccessState,
    NotEvaluatedReason,
    PrincipalType,
)
from entra_ai_audit.models.permissions import AppRoleAssignment
from entra_ai_audit.models.snapshot import TenantMetadata, TenantSnapshot
from entra_ai_audit.remediation.generator import generate_remediations
from entra_ai_audit.reporting.json_renderer import write_json_report

from .conftest import GRAPH_ID


def test_ca_001_security_defaults_enabled_avoids_false_positive(
    base_metadata: TenantMetadata,
) -> None:
    snap_sec_def = TenantSnapshot(
        metadata=base_metadata.model_copy(
            update={
                "security_defaults_enabled": True,
                "workload_id_premium_enabled": False,
            }
        )
    )
    report = run_audit(snap_sec_def, packs="ca")
    assert [f for f in report.findings if f.rule_id == "CA-001"] == []
    evals = {c.rule_id: c for c in report.check_evaluations}
    assert evals["CA-001"].status == CheckStatus.PASSED
    assert "Security Defaults" in evals["CA-001"].detail


def test_ca_001_triggers_when_legacy_or_mfa_missing_and_remediation_is_report_only(
    tmp_path: Path,
    base_metadata: TenantMetadata,
) -> None:
    snap = TenantSnapshot(
        metadata=base_metadata.model_copy(
            update={
                "security_defaults_enabled": False,
                "workload_id_premium_enabled": True,
                "collection_status": {"conditional_access_policies": "collected"},
            }
        )
    )
    report = run_audit(snap, packs="ca")
    ca001 = [f for f in report.findings if f.rule_id == "CA-001"]
    assert len(ca001) == 1
    assert ca001[0].evidence["legacy_auth_blocked"] is False
    assert ca001[0].evidence["baseline_mfa_enforced"] is False

    findings_file = write_json_report(report, tmp_path / "findings.json")
    rem = generate_remediations(findings_file, tmp_path / "rem", rule_filter="CA-001")
    script = rem.scripts[0].path.read_text(encoding="utf-8")
    assert "enabledForReportingButNotEnforced" in script
    assert "$BreakGlassUserIds" in script
    assert "Mandatory = $true" in script


def test_ca_002_privileged_phishable_mfa_mapped_to_cyber_essentials(
    base_metadata: TenantMetadata,
) -> None:
    u_sms = HumanUser(
        id="u-sms",
        user_principal_name="admin.sms@severnvalleylogistics.example",
        display_name="SMS Admin",
        is_privileged=True,
    )
    u_fido = HumanUser(
        id="u-fido",
        user_principal_name="admin.fido@severnvalleylogistics.example",
        display_name="FIDO Admin",
        is_privileged=True,
        fido2_registered=True,
    )
    snap = TenantSnapshot(
        metadata=base_metadata.model_copy(
            update={"security_defaults_enabled": True, "workload_id_premium_enabled": True}
        ),
        users=(u_sms, u_fido),
        auth_methods=(
            UserAuthMethodSummary(
                user_id="u-sms",
                user_principal_name=u_sms.user_principal_name,
                display_name=u_sms.display_name,
                methods_registered=("sms", "voice"),
                is_privileged=True,
                default_method="sms",
            ),
            UserAuthMethodSummary(
                user_id="u-fido",
                user_principal_name=u_fido.user_principal_name,
                display_name=u_fido.display_name,
                methods_registered=("fido2",),
                is_privileged=True,
                default_method="fido2",
            ),
        ),
    )
    report = run_audit(snap, packs="ca")
    ca002 = [f for f in report.findings if f.rule_id == "CA-002"]
    assert len(ca002) == 1
    assert ca002[0].subject_id == "u-sms"
    ce_controls = [
        m.control_name
        for m in ca002[0].control_mappings
        if m.framework == CYBER_ESSENTIALS_FRAMEWORK_NAME
    ]
    assert "User access control" in ce_controls


def test_ca_003_licence_aware_workload_ca_and_overbroad_exclusions(
    tmp_path: Path,
    base_metadata: TenantMetadata,
    graph_resource_sp: ServicePrincipal,
) -> None:
    bg = HumanUser(
        id="u-bg",
        user_principal_name="bg@severnvalleylogistics.example",
        display_name="Break Glass",
        is_break_glass=True,
    )
    sp = ServicePrincipal(
        id="sp-t0",
        app_id="app-t0",
        display_name="Tier0 Automation SP",
    )
    role = AppRoleAssignment(
        id="ar-1",
        principal_id="sp-t0",
        principal_type=PrincipalType.SERVICE_PRINCIPAL,
        resource_id=GRAPH_ID,
        app_role_id="r-1",
        app_role_value="RoleManagement.ReadWrite.Directory",
    )
    clean_mfa = ConditionalAccessPolicy(
        id="cap-clean",
        display_name="Clean MFA Policy",
        state=ConditionalAccessState.ENABLED,
        include_users=("All",),
        exclude_users=("u-bg",),
        include_applications=("All",),
        grant_controls=("mfa",),
    )
    legacy_block = ConditionalAccessPolicy(
        id="cap-legacy",
        display_name="Block Legacy",
        state=ConditionalAccessState.ENABLED,
        include_users=("All",),
        exclude_users=("u-bg",),
        include_applications=("All",),
        client_app_types=("exchangeActiveSync", "other"),
        grant_controls=("block",),
    )

    # Case 1: Workload ID Premium NOT licensed -> CA-003 emits NOT_EVALUATED (licence_required)
    snap_unlicensed = TenantSnapshot(
        metadata=base_metadata.model_copy(
            update={"workload_id_premium_enabled": False, "security_defaults_enabled": False}
        ),
        users=(bg,),
        service_principals=(graph_resource_sp, sp),
        app_role_assignments=(role,),
        conditional_access_policies=(clean_mfa, legacy_block),
    )
    rep_unlic = run_audit(snap_unlicensed, packs="ca")
    assert [f for f in rep_unlic.findings if f.rule_id == "CA-003"] == []
    evals = {c.rule_id: c for c in rep_unlic.check_evaluations}
    assert evals["CA-003"].status == CheckStatus.NOT_EVALUATED
    assert evals["CA-003"].reason == NotEvaluatedReason.LICENCE_REQUIRED

    # Case 2: Licensed + overbroad group exclusion -> triggers both sub-checks of CA-003
    bad_mfa = clean_mfa.model_copy(
        update={"id": "cap-bad", "exclude_groups": ("grp-all-staff",)}
    )
    snap_licensed = snap_unlicensed.model_copy(
        update={
            "metadata": snap_unlicensed.metadata.model_copy(
                update={"workload_id_premium_enabled": True}
            ),
            "conditional_access_policies": (bad_mfa, legacy_block),
        }
    )
    rep_lic = run_audit(snap_licensed, packs="ca")
    ca003 = [f for f in rep_lic.findings if f.rule_id == "CA-003"]
    assert len(ca003) == 2
    assert {f.evidence["check_type"] for f in ca003} == {
        "missing_workload_identity_ca",
        "overbroad_ca_exclusions",
    }

    # Verify REM-CA-003 uses report-only mode and mandatory BreakGlassUserIds
    findings_file = write_json_report(rep_lic, tmp_path / "findings.json")
    rem = generate_remediations(findings_file, tmp_path / "rem", rule_filter="CA-003")
    assert len(rem.scripts) == 2
    for item in rem.scripts:
        txt = item.path.read_text(encoding="utf-8")
        assert "$BreakGlassUserIds" in txt
        assert "enabledForReportingButNotEnforced" in txt
