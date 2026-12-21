"""Scale and performance test with 500+ synthetic Entra entities."""

import time
from datetime import timedelta
from pathlib import Path

from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.models.entities import (
    AgentBlueprint,
    Credential,
    HumanUser,
    ManagedIdentity,
    ServicePrincipal,
)
from entra_ai_audit.models.enums import (
    ConsentType,
    CredentialType,
    ManagedIdentityType,
    PrincipalType,
    TrustTier,
)
from entra_ai_audit.models.permissions import AppRoleAssignment, OAuth2PermissionGrant
from entra_ai_audit.models.snapshot import TenantMetadata, TenantSnapshot
from entra_ai_audit.reporting.html_renderer import write_html_report
from entra_ai_audit.reporting.json_renderer import write_json_report
from entra_ai_audit.reporting.markdown_renderer import write_markdown_report

from .conftest import AS_OF, GRAPH_ID


def test_560_entity_synthetic_tenant_audits_and_renders_under_5_seconds(
    tmp_path: Path,
    base_metadata: TenantMetadata,
    graph_resource_sp: ServicePrincipal,
) -> None:
    users = tuple(
        HumanUser(
            id=f"u-{i:04d}",
            user_principal_name=f"user{i:04d}@severnvalleylogistics.example",
            display_name=f"Synthetic User {i:04d}",
            account_enabled=(i % 10 != 0),
            is_privileged=(i < 5),
        )
        for i in range(200)
    )

    sps: list[ServicePrincipal] = [graph_resource_sp]
    for i in range(249):
        owner = (f"u-{(i % 200):04d}",) if i % 7 != 0 else ()
        cred_end_days = 15 if i % 15 == 0 else (500 if i % 9 == 0 else 120)
        sps.append(
            ServicePrincipal(
                id=f"sp-{i:04d}",
                app_id=f"app-sp-{i:04d}",
                display_name=f"Synthetic App {i:04d}",
                verified_publisher=(i % 4 != 0),
                sign_in_audience="AzureADMultipleOrgs" if i % 6 == 0 else "AzureADMyOrg",
                owner_ids=owner,
                credentials=(
                    Credential(
                        key_id=f"cred-sp-{i:04d}",
                        credential_type=CredentialType.SECRET,
                        start_date_time=AS_OF - timedelta(days=40),
                        end_date_time=AS_OF + timedelta(days=cred_end_days),
                    ),
                ),
                last_sign_in_date_time=AS_OF - timedelta(days=120 if i % 8 == 0 else 2),
            )
        )

    mis = tuple(
        ManagedIdentity(
            id=f"mi-{i:04d}",
            app_id=f"app-mi-{i:04d}",
            display_name=f"Synthetic MI {i:04d}",
            identity_type=(
                ManagedIdentityType.USER_ASSIGNED
                if i % 2 == 0
                else ManagedIdentityType.SYSTEM_ASSIGNED
            ),
            azure_resource_id=f"/subscriptions/sub/resourceGroups/rg/mi-{i:04d}",
            owner_ids=("u-0001",) if i % 3 != 0 else (),
            last_sign_in_date_time=AS_OF - timedelta(days=1),
        )
        for i in range(50)
    )

    bps: list[AgentBlueprint] = []
    for i in range(60):
        parent_sp = f"sp-{(i % 10):04d}" if i < 20 else None
        parent_bp = f"bp-{(i - 20):04d}" if 20 <= i < 40 else None
        bps.append(
            AgentBlueprint(
                id=f"bp-{i:04d}",
                blueprint_id=f"blueprint-{i:04d}",
                app_id=f"app-bp-{i:04d}",
                display_name=f"Synthetic Agent {i:04d}",
                publisher_verified=(i >= 45),
                trust_tier=TrustTier.VERIFIED if i >= 45 else TrustTier.UNVERIFIED,
                parent_principal_id=parent_sp,
                delegated_from_blueprint_id=parent_bp,
                sponsor_user_ids=("u-0002",) if i % 5 != 0 else (),
                owner_ids=("u-0001",) if i % 5 != 0 else (),
                autonomous_execution=(i % 4 == 0),
                last_sign_in_date_time=AS_OF - timedelta(days=2),
            )
        )

    app_roles = tuple(
        AppRoleAssignment(
            id=f"ar-{i:04d}",
            principal_id=f"sp-{(i % 200):04d}",
            principal_type=PrincipalType.SERVICE_PRINCIPAL,
            resource_id=GRAPH_ID,
            app_role_id=f"role-{i:04d}",
            app_role_value="Mail.ReadWrite" if i % 10 == 0 else "User.Read.All",
        )
        for i in range(250)
    ) + tuple(
        AppRoleAssignment(
            id=f"ar-mi-{i:04d}",
            principal_id=f"mi-{i:04d}",
            principal_type=PrincipalType.MANAGED_IDENTITY,
            resource_id=GRAPH_ID,
            app_role_id="role-app-rw",
            app_role_value="Application.ReadWrite.All",
        )
        for i in range(10)
    )

    grants = tuple(
        OAuth2PermissionGrant(
            id=f"og-{i:04d}",
            client_id=f"sp-{(i % 140):04d}",
            consent_type=ConsentType.ALL_PRINCIPALS if i % 5 == 0 else ConsentType.PRINCIPAL,
            principal_id=None if i % 5 == 0 else "u-0001",
            resource_id=GRAPH_ID,
            scope="Mail.Read Files.Read.All" if i % 5 == 0 else "User.Read",
        )
        for i in range(140)
    )

    snapshot = TenantSnapshot(
        metadata=base_metadata,
        users=users,
        service_principals=tuple(sps),
        managed_identities=mis,
        agent_blueprints=tuple(bps),
        app_role_assignments=app_roles,
        oauth2_permission_grants=grants,
    )

    total_entities = (
        len(snapshot.users)
        + len(snapshot.service_principals)
        + len(snapshot.managed_identities)
        + len(snapshot.agent_blueprints)
    )
    assert total_entities == 560

    start = time.perf_counter()
    report = run_audit(snapshot)
    write_html_report(report, tmp_path / "report.html")
    write_markdown_report(report, tmp_path / "report.md")
    write_json_report(report, tmp_path / "findings.json")
    elapsed = time.perf_counter() - start

    assert elapsed < 5.0, f"560-entity audit and rendering took {elapsed:.2f}s (budget < 5.0s)"
    assert report.risk_summary.total_findings > 0
    assert (tmp_path / "report.html").stat().st_size > 1000
