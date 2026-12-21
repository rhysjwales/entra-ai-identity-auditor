"""Individual positive, negative, boundary, and deduplication tests for NHI-001 to NHI-012."""

from datetime import UTC, datetime, timedelta

from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.models.entities import (
    AgentBlueprint,
    Credential,
    HumanUser,
    ManagedIdentity,
    ServicePrincipal,
)
from entra_ai_audit.models.enums import (
    CheckStatus,
    ConsentType,
    CredentialType,
    ManagedIdentityType,
    NotEvaluatedReason,
    PrincipalType,
    TrustTier,
)
from entra_ai_audit.models.permissions import AppRoleAssignment, OAuth2PermissionGrant
from entra_ai_audit.models.snapshot import TenantMetadata, TenantSnapshot

from .conftest import ACTIVE_USER_ID, AS_OF, DISABLED_USER_ID, GRAPH_ID


def _make_cred(
    key_id: str,
    *,
    cred_type: CredentialType = CredentialType.SECRET,
    start_offset_days: int = -30,
    end_offset_days: int = 90,
) -> Credential:
    return Credential(
        key_id=key_id,
        display_name=key_id,
        credential_type=cred_type,
        start_date_time=AS_OF + timedelta(days=start_offset_days),
        end_date_time=AS_OF + timedelta(days=end_offset_days),
    )


def _rule_ids_for(snapshot: TenantSnapshot, subject_id: str | None = None) -> list[str]:
    report = run_audit(snapshot)
    return [f.rule_id for f in report.findings if subject_id is None or f.subject_id == subject_id]


def test_nhi_001_transitive_escalation_positive_and_negative(
    base_metadata: TenantMetadata,
    graph_resource_sp: ServicePrincipal,
    base_users: tuple[HumanUser, HumanUser],
) -> None:
    parent_sp = ServicePrincipal(
        id="sp-parent",
        app_id="app-parent",
        display_name="Parent Hub",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
        last_sign_in_date_time=AS_OF - timedelta(days=1),
    )
    blueprint = AgentBlueprint(
        id="bp-1",
        blueprint_id="bp-001",
        app_id="app-bp-1",
        display_name="Invoice Agent",
        parent_principal_id="sp-parent",
        sponsor_user_ids=(ACTIVE_USER_ID,),
        owner_ids=(ACTIVE_USER_ID,),
        last_sign_in_date_time=AS_OF - timedelta(days=1),
    )
    clean_bp = AgentBlueprint(
        id="bp-clean",
        blueprint_id="bp-002",
        app_id="app-bp-2",
        display_name="Clean FAQ Agent",
        publisher_verified=True,
        trust_tier=TrustTier.VERIFIED,
        sponsor_user_ids=(ACTIVE_USER_ID,),
        owner_ids=(ACTIVE_USER_ID,),
        last_sign_in_date_time=AS_OF - timedelta(days=1),
    )
    snapshot = TenantSnapshot(
        metadata=base_metadata,
        users=base_users,
        service_principals=(graph_resource_sp, parent_sp),
        agent_blueprints=(blueprint, clean_bp),
        app_role_assignments=(
            AppRoleAssignment(
                id="ar-1",
                principal_id="sp-parent",
                principal_type=PrincipalType.SERVICE_PRINCIPAL,
                resource_id=GRAPH_ID,
                app_role_id="r-1",
                app_role_value="RoleManagement.ReadWrite.Directory",
            ),
            AppRoleAssignment(
                id="ar-2",
                principal_id="sp-parent",
                principal_type=PrincipalType.SERVICE_PRINCIPAL,
                resource_id=GRAPH_ID,
                app_role_id="r-2",
                app_role_value="Mail.ReadWrite",
            ),
        ),
    )
    report = run_audit(snapshot)
    nhi001 = [f for f in report.findings if f.rule_id == "NHI-001"]
    assert len(nhi001) == 1  # consolidated across both Tier 0 roles
    assert nhi001[0].subject_id == "bp-1"
    assert nhi001[0].evidence["reached_permissions"] == [
        "Mail.ReadWrite",
        "RoleManagement.ReadWrite.Directory",
    ]
    assert _rule_ids_for(snapshot, "bp-clean") == []


def test_nhi_002_unverified_all_principals_oauth_positive_and_negative(
    base_metadata: TenantMetadata,
    graph_resource_sp: ServicePrincipal,
    base_users: tuple[HumanUser, HumanUser],
) -> None:
    unverified_sp = ServicePrincipal(
        id="sp-unv",
        app_id="app-unv",
        display_name="Unverified App",
        verified_publisher=False,
        owner_ids=(ACTIVE_USER_ID,),
        last_sign_in_date_time=AS_OF - timedelta(days=1),
    )
    verified_sp = ServicePrincipal(
        id="sp-ver",
        app_id="app-ver",
        display_name="Verified App",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
        last_sign_in_date_time=AS_OF - timedelta(days=1),
    )
    snapshot = TenantSnapshot(
        metadata=base_metadata,
        users=base_users,
        service_principals=(graph_resource_sp, unverified_sp, verified_sp),
        oauth2_permission_grants=(
            OAuth2PermissionGrant(
                id="g-1",
                client_id="sp-unv",
                consent_type=ConsentType.ALL_PRINCIPALS,
                resource_id=GRAPH_ID,
                scope="Mail.Read Files.Read.All",
            ),
            OAuth2PermissionGrant(
                id="g-2",
                client_id="sp-ver",
                consent_type=ConsentType.ALL_PRINCIPALS,
                resource_id=GRAPH_ID,
                scope="Mail.Read",
            ),
        ),
    )
    assert "NHI-002" in _rule_ids_for(snapshot, "sp-unv")
    assert "NHI-002" not in _rule_ids_for(snapshot, "sp-ver")


def test_nhi_003_direct_tier0_app_role_positive_negative_and_dedup(
    base_metadata: TenantMetadata,
    graph_resource_sp: ServicePrincipal,
    base_users: tuple[HumanUser, HumanUser],
) -> None:
    sp_priv = ServicePrincipal(
        id="sp-priv",
        app_id="app-priv",
        display_name="Privileged SP",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
        last_sign_in_date_time=AS_OF - timedelta(days=1),
    )
    sp_safe = ServicePrincipal(
        id="sp-safe",
        app_id="app-safe",
        display_name="Safe Reader SP",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
        last_sign_in_date_time=AS_OF - timedelta(days=1),
    )
    snapshot = TenantSnapshot(
        metadata=base_metadata,
        users=base_users,
        service_principals=(graph_resource_sp, sp_priv, sp_safe),
        app_role_assignments=(
            AppRoleAssignment(
                id="a1",
                principal_id="sp-priv",
                principal_type=PrincipalType.SERVICE_PRINCIPAL,
                resource_id=GRAPH_ID,
                app_role_id="r1",
                app_role_value="Directory.ReadWrite.All",
            ),
            AppRoleAssignment(
                id="a2",
                principal_id="sp-priv",
                principal_type=PrincipalType.SERVICE_PRINCIPAL,
                resource_id=GRAPH_ID,
                app_role_id="r2",
                app_role_value="User.ReadWrite.All",
            ),
            AppRoleAssignment(
                id="a3",
                principal_id="sp-safe",
                principal_type=PrincipalType.SERVICE_PRINCIPAL,
                resource_id=GRAPH_ID,
                app_role_id="r3",
                app_role_value="User.Read.All",
            ),
        ),
    )
    assert _rule_ids_for(snapshot, "sp-priv") == ["NHI-003"]
    assert _rule_ids_for(snapshot, "sp-safe") == []


def test_nhi_004_orphaned_high_privilege_nhi_disabled_and_empty_owner(
    base_metadata: TenantMetadata,
    graph_resource_sp: ServicePrincipal,
    base_users: tuple[HumanUser, HumanUser],
) -> None:
    sp_disabled_owner = ServicePrincipal(
        id="sp-orphan",
        app_id="app-orphan",
        display_name="Orphan SP",
        verified_publisher=True,
        owner_ids=(DISABLED_USER_ID,),
        last_sign_in_date_time=AS_OF - timedelta(days=1),
    )
    sp_owned = ServicePrincipal(
        id="sp-owned",
        app_id="app-owned",
        display_name="Owned SP",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
        last_sign_in_date_time=AS_OF - timedelta(days=1),
    )
    snapshot = TenantSnapshot(
        metadata=base_metadata,
        users=base_users,
        service_principals=(graph_resource_sp, sp_disabled_owner, sp_owned),
        app_role_assignments=(
            AppRoleAssignment(
                id="a1",
                principal_id="sp-orphan",
                principal_type=PrincipalType.SERVICE_PRINCIPAL,
                resource_id=GRAPH_ID,
                app_role_id="r1",
                app_role_value="Mail.Read",
            ),
            AppRoleAssignment(
                id="a2",
                principal_id="sp-owned",
                principal_type=PrincipalType.SERVICE_PRINCIPAL,
                resource_id=GRAPH_ID,
                app_role_id="r2",
                app_role_value="Mail.Read",
            ),
        ),
    )
    assert "NHI-004" in _rule_ids_for(snapshot, "sp-orphan")
    assert "NHI-004" not in _rule_ids_for(snapshot, "sp-owned")


def test_nhi_005_autonomous_agent_without_sponsor_or_owner(
    base_metadata: TenantMetadata,
    base_users: tuple[HumanUser, HumanUser],
) -> None:
    bp_unowned = AgentBlueprint(
        id="bp-auto-bad",
        blueprint_id="bp-bad",
        app_id="app-bad",
        display_name="Unowned Autonomous Agent",
        autonomous_execution=True,
        sponsor_user_ids=(ACTIVE_USER_ID,),
        owner_ids=(DISABLED_USER_ID,),
    )
    bp_governed = AgentBlueprint(
        id="bp-auto-good",
        blueprint_id="bp-good",
        app_id="app-good",
        display_name="Governed Autonomous Agent",
        autonomous_execution=True,
        sponsor_user_ids=(ACTIVE_USER_ID,),
        owner_ids=(ACTIVE_USER_ID,),
    )
    snapshot = TenantSnapshot(
        metadata=base_metadata,
        users=base_users,
        agent_blueprints=(bp_unowned, bp_governed),
    )
    assert "NHI-005" in _rule_ids_for(snapshot, "bp-auto-bad")
    assert "NHI-005" not in _rule_ids_for(snapshot, "bp-auto-good")


def test_nhi_006_multi_hop_delegation_sprawl(
    base_metadata: TenantMetadata,
    base_users: tuple[HumanUser, HumanUser],
) -> None:
    sp_root = ServicePrincipal(
        id="sp-root",
        app_id="app-root",
        display_name="Root SP",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
    )
    bp_mid = AgentBlueprint(
        id="bp-mid",
        blueprint_id="bp-mid",
        app_id="app-mid",
        display_name="Mid Blueprint",
        parent_principal_id="sp-root",
        sponsor_user_ids=(ACTIVE_USER_ID,),
        owner_ids=(ACTIVE_USER_ID,),
    )
    bp_leaf = AgentBlueprint(
        id="bp-leaf",
        blueprint_id="bp-leaf",
        app_id="app-leaf",
        display_name="Leaf Agent",
        delegated_from_blueprint_id="bp-mid",
        sponsor_user_ids=(ACTIVE_USER_ID,),
        owner_ids=(ACTIVE_USER_ID,),
    )
    snapshot = TenantSnapshot(
        metadata=base_metadata,
        users=base_users,
        service_principals=(sp_root,),
        agent_blueprints=(bp_mid, bp_leaf),
    )
    assert "NHI-006" in _rule_ids_for(snapshot, "bp-leaf")
    assert "NHI-006" not in _rule_ids_for(snapshot, "bp-mid")


def test_nhi_007_managed_identity_excessive_graph_privileges(
    base_metadata: TenantMetadata,
    graph_resource_sp: ServicePrincipal,
    base_users: tuple[HumanUser, HumanUser],
) -> None:
    mi_bad = ManagedIdentity(
        id="mi-bad",
        app_id="app-mi-bad",
        display_name="Overprivileged MI",
        identity_type=ManagedIdentityType.USER_ASSIGNED,
        azure_resource_id="/subscriptions/sub/resourceGroups/rg/mi-bad",
        owner_ids=(ACTIVE_USER_ID,),
    )
    mi_clean = ManagedIdentity(
        id="mi-clean",
        app_id="app-mi-clean",
        display_name="Clean MI",
        identity_type=ManagedIdentityType.SYSTEM_ASSIGNED,
        azure_resource_id="/subscriptions/sub/resourceGroups/rg/mi-clean",
        owner_ids=(ACTIVE_USER_ID,),
    )
    snapshot = TenantSnapshot(
        metadata=base_metadata,
        users=base_users,
        service_principals=(graph_resource_sp,),
        managed_identities=(mi_bad, mi_clean),
        app_role_assignments=(
            AppRoleAssignment(
                id="ar-mi",
                principal_id="mi-bad",
                principal_type=PrincipalType.MANAGED_IDENTITY,
                resource_id=GRAPH_ID,
                app_role_id="r-app-rw",
                app_role_value="Application.ReadWrite.All",
            ),
        ),
    )
    assert _rule_ids_for(snapshot, "mi-bad") == ["NHI-007"]
    assert _rule_ids_for(snapshot, "mi-clean") == []


def test_nhi_008_credential_lifetime_and_secret_age_boundaries(
    base_metadata: TenantMetadata,
    base_users: tuple[HumanUser, HumanUser],
) -> None:
    # 365-day cert -> clean; 366-day cert -> triggers NHI-008
    sp_365 = ServicePrincipal(
        id="sp-365",
        app_id="app-365",
        display_name="365d Cert SP",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
        credentials=(
            _make_cred(
                "k-365",
                cred_type=CredentialType.CERTIFICATE,
                start_offset_days=-100,
                end_offset_days=265,
            ),
        ),
    )
    sp_366 = ServicePrincipal(
        id="sp-366",
        app_id="app-366",
        display_name="366d Cert SP",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
        credentials=(
            _make_cred(
                "k-366",
                cred_type=CredentialType.CERTIFICATE,
                start_offset_days=-100,
                end_offset_days=266,
            ),
        ),
    )
    # 180-day-old secret -> clean; 181-day-old secret -> triggers NHI-008
    sp_age_180 = ServicePrincipal(
        id="sp-180",
        app_id="app-180",
        display_name="180d Secret SP",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
        credentials=(
            _make_cred(
                "k-180",
                cred_type=CredentialType.SECRET,
                start_offset_days=-180,
                end_offset_days=60,
            ),
        ),
    )
    sp_age_181 = ServicePrincipal(
        id="sp-181",
        app_id="app-181",
        display_name="181d Secret SP",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
        credentials=(
            _make_cred(
                "k-181",
                cred_type=CredentialType.SECRET,
                start_offset_days=-181,
                end_offset_days=60,
            ),
        ),
    )
    snapshot = TenantSnapshot(
        metadata=base_metadata,
        users=base_users,
        service_principals=(sp_365, sp_366, sp_age_180, sp_age_181),
    )
    assert "NHI-008" not in _rule_ids_for(snapshot, "sp-365")
    assert "NHI-008" in _rule_ids_for(snapshot, "sp-366")
    assert "NHI-008" not in _rule_ids_for(snapshot, "sp-180")
    assert "NHI-008" in _rule_ids_for(snapshot, "sp-181")


def test_nhi_009_expired_credential_retained(
    base_metadata: TenantMetadata,
    base_users: tuple[HumanUser, HumanUser],
) -> None:
    sp_exp = ServicePrincipal(
        id="sp-exp",
        app_id="app-exp",
        display_name="Expired Cred SP",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
        credentials=(_make_cred("k-expired", start_offset_days=-200, end_offset_days=-1),),
    )
    sp_ok = ServicePrincipal(
        id="sp-ok",
        app_id="app-ok",
        display_name="Valid Cred SP",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
        credentials=(_make_cred("k-valid", start_offset_days=-30, end_offset_days=60),),
    )
    snapshot = TenantSnapshot(
        metadata=base_metadata,
        users=base_users,
        service_principals=(sp_exp, sp_ok),
    )
    assert _rule_ids_for(snapshot, "sp-exp") == ["NHI-009"]
    assert _rule_ids_for(snapshot, "sp-ok") == []


def test_nhi_010_stale_nhi_boundary_89_vs_90_days(
    base_metadata: TenantMetadata,
    graph_resource_sp: ServicePrincipal,
    base_users: tuple[HumanUser, HumanUser],
) -> None:
    sp_89 = ServicePrincipal(
        id="sp-89",
        app_id="app-89",
        display_name="89d Inactive SP",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
        credentials=(_make_cred("k-89"),),
        last_sign_in_date_time=AS_OF - timedelta(days=89),
    )
    sp_90 = ServicePrincipal(
        id="sp-90",
        app_id="app-90",
        display_name="90d Inactive SP",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
        credentials=(_make_cred("k-90"),),
        last_sign_in_date_time=AS_OF - timedelta(days=90),
    )
    snapshot = TenantSnapshot(
        metadata=base_metadata,
        users=base_users,
        service_principals=(graph_resource_sp, sp_89, sp_90),
        app_role_assignments=(
            AppRoleAssignment(
                id="ar-89",
                principal_id="sp-89",
                principal_type=PrincipalType.SERVICE_PRINCIPAL,
                resource_id=GRAPH_ID,
                app_role_id="r",
                app_role_value="User.Read.All",
            ),
            AppRoleAssignment(
                id="ar-90",
                principal_id="sp-90",
                principal_type=PrincipalType.SERVICE_PRINCIPAL,
                resource_id=GRAPH_ID,
                app_role_id="r",
                app_role_value="User.Read.All",
            ),
        ),
    )
    assert "NHI-010" not in _rule_ids_for(snapshot, "sp-89")
    assert "NHI-010" in _rule_ids_for(snapshot, "sp-90")


def test_nhi_011_multitenant_unverified_app(
    base_metadata: TenantMetadata,
    graph_resource_sp: ServicePrincipal,
    base_users: tuple[HumanUser, HumanUser],
) -> None:
    sp_multi = ServicePrincipal(
        id="sp-multi",
        app_id="app-multi",
        display_name="Unverified MultiTenant SaaS",
        verified_publisher=False,
        sign_in_audience="AzureADMultipleOrgs",
        owner_ids=(ACTIVE_USER_ID,),
        last_sign_in_date_time=AS_OF - timedelta(days=2),
    )
    sp_single = ServicePrincipal(
        id="sp-single",
        app_id="app-single",
        display_name="SingleTenant Unverified",
        verified_publisher=False,
        sign_in_audience="AzureADMyOrg",
        owner_ids=(ACTIVE_USER_ID,),
        last_sign_in_date_time=AS_OF - timedelta(days=2),
    )
    snapshot = TenantSnapshot(
        metadata=base_metadata,
        users=base_users,
        service_principals=(graph_resource_sp, sp_multi, sp_single),
        oauth2_permission_grants=(
            OAuth2PermissionGrant(
                id="g-m",
                client_id="sp-multi",
                consent_type=ConsentType.PRINCIPAL,
                principal_id=ACTIVE_USER_ID,
                resource_id=GRAPH_ID,
                scope="Files.Read.All",
            ),
            OAuth2PermissionGrant(
                id="g-s",
                client_id="sp-single",
                consent_type=ConsentType.PRINCIPAL,
                principal_id=ACTIVE_USER_ID,
                resource_id=GRAPH_ID,
                scope="Files.Read.All",
            ),
        ),
    )
    assert _rule_ids_for(snapshot, "sp-multi") == ["NHI-011"]
    assert _rule_ids_for(snapshot, "sp-single") == []


def test_nhi_012_expiring_within_30_days_boundary(
    base_metadata: TenantMetadata,
    base_users: tuple[HumanUser, HumanUser],
) -> None:
    sp_30 = ServicePrincipal(
        id="sp-30d",
        app_id="app-30d",
        display_name="Expiring in 30d SP",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
        credentials=(_make_cred("k-30", start_offset_days=-60, end_offset_days=30),),
    )
    sp_31 = ServicePrincipal(
        id="sp-31d",
        app_id="app-31d",
        display_name="Expiring in 31d SP",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
        credentials=(_make_cred("k-31", start_offset_days=-60, end_offset_days=31),),
    )
    snapshot = TenantSnapshot(
        metadata=base_metadata,
        users=base_users,
        service_principals=(sp_30, sp_31),
    )
    assert _rule_ids_for(snapshot, "sp-30d") == ["NHI-012"]
    assert _rule_ids_for(snapshot, "sp-31d") == []


def test_finding_ids_are_deterministic_across_repeated_runs(
    demo_snapshot: TenantSnapshot,
) -> None:
    report_a = run_audit(demo_snapshot, generated_at_utc=datetime(2026, 6, 15, tzinfo=UTC))
    report_b = run_audit(demo_snapshot, generated_at_utc=datetime(2026, 6, 15, tzinfo=UTC))
    assert [f.finding_id for f in report_a.findings] == [f.finding_id for f in report_b.findings]


def test_nhi_010_distinguishes_never_signed_in_from_telemetry_unavailable(
    base_metadata: TenantMetadata,
    graph_resource_sp: ServicePrincipal,
    base_users: tuple[HumanUser, HumanUser],
) -> None:
    sp_no_signin = ServicePrincipal(
        id="sp-never-or-unknown",
        app_id="app-never-or-unknown",
        display_name="Active Production Sync App",
        verified_publisher=True,
        owner_ids=(ACTIVE_USER_ID,),
        credentials=(_make_cred("k-active"),),
        created_date_time=AS_OF - timedelta(days=180),
        last_sign_in_date_time=None,
    )
    assignment = AppRoleAssignment(
        id="ar-sync",
        principal_id="sp-never-or-unknown",
        principal_type=PrincipalType.SERVICE_PRINCIPAL,
        resource_id=GRAPH_ID,
        app_role_id="r",
        app_role_value="User.Read.All",
    )

    # Case 1: Sign-in telemetry IS available (default) -> never signed in uses created_date_time
    snap_available = TenantSnapshot(
        metadata=base_metadata.model_copy(update={"sign_in_telemetry_available": True}),
        users=base_users,
        service_principals=(graph_resource_sp, sp_no_signin),
        app_role_assignments=(assignment,),
    )
    rep_available = run_audit(snap_available)
    assert "NHI-010" in [f.rule_id for f in rep_available.findings]
    nhi010_eval_avail = next(c for c in rep_available.check_evaluations if c.rule_id == "NHI-010")
    assert nhi010_eval_avail.status == CheckStatus.TRIGGERED
    assert nhi010_eval_avail.finding_count == 1

    # Case 2: Sign-in telemetry is UNAVAILABLE (e.g. beta endpoint 403/404) -> NOT_EVALUATED, zero false positives
    snap_unavail = TenantSnapshot(
        metadata=base_metadata.model_copy(
            update={
                "sign_in_telemetry_available": False,
                "collection_status": {"sp_sign_in_activities": "telemetry_unavailable"},
            }
        ),
        users=base_users,
        service_principals=(graph_resource_sp, sp_no_signin),
        app_role_assignments=(assignment,),
    )
    rep_unavail = run_audit(snap_unavail)
    assert "NHI-010" not in [f.rule_id for f in rep_unavail.findings]
    nhi010_eval_unavail = next(c for c in rep_unavail.check_evaluations if c.rule_id == "NHI-010")
    assert nhi010_eval_unavail.status == CheckStatus.NOT_EVALUATED
    assert nhi010_eval_unavail.reason == NotEvaluatedReason.TELEMETRY_UNAVAILABLE
    assert nhi010_eval_unavail.affected_subject_ids == ("sp-never-or-unknown",)


def test_licence_aware_not_evaluated_checks_for_p2_and_permissions(
    base_metadata: TenantMetadata,
) -> None:
    # Tenant without Entra ID P2 licence
    snap_no_p2 = TenantSnapshot(
        metadata=base_metadata.model_copy(
            update={"entra_p2_enabled": False, "workload_id_premium_enabled": False}
        )
    )
    rep_no_p2 = run_audit(snap_no_p2)
    by_rule = {c.rule_id: c for c in rep_no_p2.check_evaluations}
    assert by_rule["PIM-002"].status == CheckStatus.NOT_EVALUATED
    assert by_rule["PIM-002"].reason == NotEvaluatedReason.LICENCE_REQUIRED
    assert by_rule["CA-003"].status == CheckStatus.NOT_EVALUATED
    assert by_rule["CA-003"].reason == NotEvaluatedReason.LICENCE_REQUIRED
    # Evaluated clean NHI rules are PASSED, not confused with NOT_EVALUATED
    assert by_rule["NHI-001"].status == CheckStatus.PASSED

    # Missing read-only Graph permissions recorded via collection_status
    snap_perm = TenantSnapshot(
        metadata=base_metadata.model_copy(
            update={
                "collection_status": {
                    "pim_policies": "permission_missing",
                    "conditional_access_policies": "pack_disabled",
                }
            }
        )
    )
    rep_perm = run_audit(snap_perm)
    by_rule_perm = {c.rule_id: c for c in rep_perm.check_evaluations}
    assert by_rule_perm["PIM-002"].status == CheckStatus.NOT_EVALUATED
    assert by_rule_perm["PIM-002"].reason == NotEvaluatedReason.PERMISSION_MISSING
    assert by_rule_perm["CA-003"].status == CheckStatus.NOT_EVALUATED
    assert by_rule_perm["CA-003"].reason == NotEvaluatedReason.PACK_DISABLED
