"""Unit and integration tests for Stage 3 read-only Microsoft Graph ingestion."""

import base64
import importlib
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from entra_ai_audit.cli import app
from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.ingest.graph_client import (
    GRAPH_BETA_BASE,
    GRAPH_V1_BASE,
    READ_ONLY_SCOPES,
    GraphDependencyError,
    GraphPermissionGuardrailError,
    GraphRequestError,
    ReadOnlyGraphClient,
    acquire_access_token,
    is_write_or_broad_scope,
    validate_readonly_token,
)
from entra_ai_audit.ingest.loader import load_snapshot
from entra_ai_audit.ingest.snapshot_writer import write_snapshot

runner = CliRunner()


def _make_fake_jwt(claims: dict[str, Any]) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').decode("ascii").rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps(claims).encode("utf-8")).decode("ascii").rstrip("=")
    return f"{header}.{body}.fakesignature"


READ_ONLY_TOKEN = _make_fake_jwt(
    {
        "scp": " ".join(READ_ONLY_SCOPES),
        "tid": "11111111-2222-4333-8444-555555555555",
    }
)


def test_readonly_scope_constants_contain_zero_write_scopes() -> None:
    expected = {
        "Application.Read.All",
        "Directory.Read.All",
        "AuditLog.Read.All",
        "DelegatedPermissionGrant.Read.All",
    }
    assert set(READ_ONLY_SCOPES) == expected
    for scope in READ_ONLY_SCOPES:
        assert not is_write_or_broad_scope(scope)


def test_acquire_access_token_requests_only_readonly_scopes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_scopes: list[list[str]] = []

    class FakePublicClientApp:
        def __init__(self, client_id: str, authority: str) -> None:
            self.client_id = client_id
            self.authority = authority

        def initiate_device_flow(self, scopes: list[str]) -> dict[str, Any]:
            captured_scopes.append(list(scopes))
            return {"user_code": "ABCD-1234", "message": "Sign in at device login"}

        def acquire_token_by_device_flow(self, flow: dict[str, Any]) -> dict[str, Any]:
            return {"access_token": READ_ONLY_TOKEN}

    class FakeMsal:
        PublicClientApplication = FakePublicClientApp

    monkeypatch.setattr(
        "entra_ai_audit.ingest.graph_client._import_msal",
        lambda: FakeMsal,
    )

    token, granted, offending = acquire_access_token(
        tenant_id="11111111-2222-4333-8444-555555555555",
        auth_mode="device-code",
        strict_readonly=True,
    )
    assert token == READ_ONLY_TOKEN
    assert offending == ()
    assert set(granted) == set(READ_ONLY_SCOPES)
    assert captured_scopes == [list(READ_ONLY_SCOPES)]
    for requested in captured_scopes[0]:
        assert not is_write_or_broad_scope(requested)


@pytest.mark.parametrize(
    "bad_claims",
    [
        {"scp": "Directory.Read.All Application.ReadWrite.All"},
        {"roles": ["Directory.Read.All", "RoleManagement.ReadWrite.Directory"]},
        {"roles": ["User.ManageIdentities.All"]},
        {"scp": "Mail.Send Directory.Read.All"},
    ],
)
def test_write_scope_token_rejected_under_strict_readonly(bad_claims: dict[str, Any]) -> None:
    bad_token = _make_fake_jwt(bad_claims)
    with pytest.raises(GraphPermissionGuardrailError) as exc_info:
        validate_readonly_token(bad_token, strict_readonly=True)
    # Token string itself must NEVER leak into exception text
    assert bad_token not in str(exc_info.value)

    # Explicitly allowing broad token succeeds and reports offending scopes
    _granted, offending = validate_readonly_token(bad_token, strict_readonly=False)
    assert len(offending) >= 1


def test_cli_scan_graph_aborts_exit_4_on_write_scope_token(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    write_token = _make_fake_jwt({"roles": ["RoleManagement.ReadWrite.Directory"]})

    class FakePublicClientApp:
        def __init__(self, client_id: str, authority: str) -> None:
            pass

        def initiate_device_flow(self, scopes: list[str]) -> dict[str, Any]:
            return {"user_code": "WXYZ", "message": "Enter code"}

        def acquire_token_by_device_flow(self, flow: dict[str, Any]) -> dict[str, Any]:
            return {"access_token": write_token}

    class FakeMsal:
        PublicClientApplication = FakePublicClientApp

    monkeypatch.setattr("entra_ai_audit.ingest.graph_client._import_msal", lambda: FakeMsal)

    res = runner.invoke(
        app,
        [
            "scan",
            "--graph",
            "--tenant-id",
            "11111111-2222-4333-8444-555555555555",
            "--out",
            str(tmp_path / "out"),
        ],
    )
    assert res.exit_code == 4, res.output
    assert "RoleManagement.ReadWrite.Directory" in res.output
    assert write_token not in res.output


def test_missing_graph_optional_dependencies_exits_4(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_import = importlib.import_module

    def fake_import(name: str, package: str | None = None) -> Any:
        if name in {"httpx", "msal"}:
            raise ImportError(f"No module named '{name}'")
        return real_import(name, package)

    monkeypatch.setattr(importlib, "import_module", fake_import)

    with pytest.raises(GraphDependencyError) as exc_info:
        ReadOnlyGraphClient(access_token=READ_ONLY_TOKEN)
    assert 'pip install "entra-ai-identity-auditor[graph]"' in str(exc_info.value)

    res = runner.invoke(
        app,
        [
            "scan",
            "--graph",
            "--tenant-id",
            "11111111-2222-4333-8444-555555555555",
            "--out",
            str(tmp_path / "out"),
        ],
    )
    assert res.exit_code == 4
    assert 'pip install "entra-ai-identity-auditor[graph]"' in res.output


def test_pagination_across_three_pages_and_non_graph_nextlink_blocked() -> None:
    page_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        page_calls.append(url)
        if "skiptoken=page2" in url:
            return httpx.Response(
                200,
                json={
                    "value": [{"id": "item-2"}],
                    "@odata.nextLink": f"{GRAPH_V1_BASE}/users?$skiptoken=page3",
                },
            )
        if "skiptoken=page3" in url:
            return httpx.Response(200, json={"value": [{"id": "item-3"}]})
        return httpx.Response(
            200,
            json={
                "value": [{"id": "item-1"}],
                "@odata.nextLink": f"{GRAPH_V1_BASE}/users?$skiptoken=page2",
            },
        )

    transport = httpx.MockTransport(handler)
    with ReadOnlyGraphClient(
        access_token=READ_ONLY_TOKEN,
        transport=transport,
        sleep_fn=lambda _: None,
    ) as client:
        items = client.get_paginated(f"{GRAPH_V1_BASE}/users")

    assert [i["id"] for i in items] == ["item-1", "item-2", "item-3"]
    assert len(page_calls) == 3

    # Verify non-Graph @odata.nextLink is rejected to prevent token leakage
    def evil_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "value": [{"id": "item-1"}],
                "@odata.nextLink": "https://evil.example/steal-token",
            },
        )

    with (
        ReadOnlyGraphClient(
            access_token=READ_ONLY_TOKEN,
            transport=httpx.MockTransport(evil_handler),
            sleep_fn=lambda _: None,
        ) as client,
        pytest.raises(GraphRequestError),
    ):
        client.get_paginated(f"{GRAPH_V1_BASE}/users")


def test_http_429_retry_after_backoff() -> None:
    attempts = 0
    recorded_sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "3"})
        if attempts == 2:
            # Verify clamping above 120 seconds
            return httpx.Response(429, headers={"Retry-After": "999"})
        return httpx.Response(200, json={"value": [{"id": "ok-after-retry"}]})

    with ReadOnlyGraphClient(
        access_token=READ_ONLY_TOKEN,
        transport=httpx.MockTransport(handler),
        sleep_fn=recorded_sleeps.append,
    ) as client:
        items = client.get_paginated(f"{GRAPH_V1_BASE}/users")

    assert attempts == 3
    assert recorded_sleeps == [3.0, 120.0]
    assert [i["id"] for i in items] == ["ok-after-retry"]


def test_collect_snapshot_beta_degradation_and_offline_round_trip(tmp_path: Path) -> None:
    graph_sp_id = "20000000-0000-4000-8000-000000000001"
    app_sp_id = "20000000-0000-4000-8000-000000000009"
    role_guid = "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.startswith(f"{GRAPH_V1_BASE}/organization"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "11111111-2222-4333-8444-555555555555",
                            "displayName": "Severn Valley Mock Tenant",
                            "verifiedDomains": [{"name": "mocktenant.example", "isDefault": True}],
                        }
                    ]
                },
            )
        if url.startswith(f"{GRAPH_V1_BASE}/directoryRoles"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "displayName": "Global Administrator",
                            "members": [{"id": "10000000-0000-4000-8000-000000000001"}],
                        }
                    ]
                },
            )
        if url.startswith(f"{GRAPH_V1_BASE}/users"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "10000000-0000-4000-8000-000000000001",
                            "userPrincipalName": "admin@mocktenant.example",
                            "displayName": "Mock Global Admin",
                            "accountEnabled": True,
                            "department": "IT",
                            "signInActivity": {"lastSignInDateTime": "2026-06-14T12:00:00Z"},
                        }
                    ]
                },
            )
        if url.startswith(f"{GRAPH_V1_BASE}/applications"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "app-obj-1",
                            "appId": "2a000000-0000-4000-8000-000000000009",
                            "signInAudience": "AzureADMultipleOrgs",
                            "passwordCredentials": [
                                {
                                    "keyId": "70000000-0000-4000-8000-000000000099",
                                    "displayName": "Long Secret",
                                    "startDateTime": "2024-06-01T00:00:00Z",
                                    "endDateTime": "2027-06-01T00:00:00Z",
                                }
                            ],
                            "keyCredentials": [],
                        }
                    ]
                },
            )
        if url.startswith(f"{GRAPH_BETA_BASE}/reports/servicePrincipalSignInActivities"):
            return httpx.Response(403, json={"error": {"message": "Licence required"}})
        if url.startswith(f"{GRAPH_BETA_BASE}/servicePrincipals"):
            return httpx.Response(404, json={"error": {"message": "Preview endpoint unavailable"}})
        if url.startswith(f"{GRAPH_V1_BASE}/servicePrincipals/{app_sp_id}/appRoleAssignments"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "60000000-0000-4000-8000-000000000099",
                            "resourceId": graph_sp_id,
                            "appRoleId": role_guid,
                            "createdDateTime": "2025-01-01T00:00:00Z",
                        }
                    ]
                },
            )
        if url.startswith(f"{GRAPH_V1_BASE}/servicePrincipals"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": graph_sp_id,
                            "appId": "00000003-0000-0000-c000-000000000000",
                            "displayName": "Microsoft Graph",
                            "servicePrincipalType": "Application",
                            "accountEnabled": True,
                            "verifiedPublisher": {
                                "verifiedPublisherId": "msft",
                                "displayName": "Microsoft",
                            },
                            "tags": ["ResourceApi"],
                            "appRoles": [
                                {
                                    "id": role_guid,
                                    "value": "RoleManagement.ReadWrite.Directory",
                                }
                            ],
                            "owners": [],
                        },
                        {
                            "id": app_sp_id,
                            "appId": "2a000000-0000-4000-8000-000000000009",
                            "displayName": "Unverified Multi-Tenant Sync",
                            "servicePrincipalType": "Application",
                            "accountEnabled": True,
                            "verifiedPublisher": {},
                            "appOwnerOrganizationId": "99999999-8888-4777-8666-555555555555",
                            "signInAudience": "AzureADMultipleOrgs",
                            "tags": [],
                            "owners": [],
                            "createdDateTime": "2025-01-01T00:00:00Z",
                        },
                    ]
                },
            )
        if url.startswith(f"{GRAPH_V1_BASE}/oauth2PermissionGrants"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "50000000-0000-4000-8000-000000000099",
                            "clientId": app_sp_id,
                            "consentType": "AllPrincipals",
                            "principalId": None,
                            "resourceId": graph_sp_id,
                            "scope": "Mail.ReadWrite Directory.Read.All",
                        }
                    ]
                },
            )
        return httpx.Response(404)

    with ReadOnlyGraphClient(
        access_token=READ_ONLY_TOKEN,
        transport=httpx.MockTransport(handler),
        sleep_fn=lambda _: None,
    ) as client:
        snapshot = client.collect_snapshot()
        warnings = list(client.warnings)

    # Graceful beta degradation recorded warnings without aborting
    assert any("403" in w for w in warnings)
    assert any("404" in w for w in warnings)
    assert snapshot.metadata.source_mode == "microsoft_graph"
    assert len(snapshot.users) == 1
    assert snapshot.users[0].is_privileged is True
    assert len(snapshot.service_principals) == 2
    assert len(snapshot.app_role_assignments) == 1
    assert snapshot.app_role_assignments[0].app_role_value == "RoleManagement.ReadWrite.Directory"

    # Serialise snapshot to fixtures/demo_tenant/ directory layout and re-audit offline
    snap_dir = tmp_path / "exported-snapshot"
    write_snapshot(snapshot, snap_dir)
    for expected_file in (
        "tenant_metadata.json",
        "users.json",
        "service_principals.json",
        "managed_identities.json",
        "agent_blueprints.json",
        "oauth2_permission_grants.json",
        "app_role_assignments.json",
    ):
        assert (snap_dir / expected_file).is_file()

    reloaded = load_snapshot(snap_dir)
    live_report = run_audit(snapshot)
    offline_report = run_audit(reloaded)
    assert live_report.risk_summary == offline_report.risk_summary
    assert [f.finding_id for f in live_report.findings] == [
        f.finding_id for f in offline_report.findings
    ]

    # Also verify CLI offline scan against the exported snapshot directory
    audit_out = tmp_path / "offline-reaudit"
    cli_res = runner.invoke(
        app,
        ["scan", "--input", str(snap_dir), "--out", str(audit_out), "--format", "json"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_findings = json.loads((audit_out / "findings.json").read_text(encoding="utf-8"))
    assert cli_findings["risk_summary"]["risk_score"] == live_report.risk_summary.risk_score
    triggered_rules = {f["rule_id"] for f in cli_findings["findings"]}
    assert {"NHI-002", "NHI-003", "NHI-004", "NHI-008", "NHI-011"}.issubset(triggered_rules)


@pytest.mark.parametrize(
    "allowed_scope",
    [
        "Group.Read.All",
        "GroupMember.Read.All",
        "RoleManagement.Read.Directory",
        "RoleManagement.Read.All",
        "RoleManagementPolicy.Read.Directory",
        "Policy.Read.All",
        "Policy.Read.AuthenticationMethod",
        "UserAuthenticationMethod.Read.All",
        "PrivilegedAccess.Read.AzureADGroup",
        "PrivilegedEligibilitySchedule.Read.AzureADGroup",
        "PrivilegedAssignmentSchedule.Read.AzureADGroup",
        "Organization.Read.All",
        "Application.Read.All",
        "Directory.Read.All",
        "AuditLog.Read.All",
        "DelegatedPermissionGrant.Read.All",
        "openid",
        "profile",
        "email",
        "offline_access",
        "User.Read",
        "group.read.all",
        "ROLEMANAGEMENT.READ.DIRECTORY",
        "https://graph.microsoft.com/Group.Read.All",
        "HTTPS://GRAPH.MICROSOFT.COM/RoleManagement.Read.Directory",
    ],
)
def test_strict_allowlist_permits_approved_readonly_scopes(allowed_scope: str) -> None:
    assert not is_write_or_broad_scope(allowed_scope)


@pytest.mark.parametrize(
    "disallowed_scope",
    [
        "User.EnableDisableAccount.All",
        "User.RevokeSessions.All",
        "Mail.Send",
        "BitlockerKey.Read.All",
        "DeviceLocalCredential.Read.All",
        "Application.ReadWrite.All",
        "RoleManagement.ReadWrite.Directory",
        "Directory.ReadWrite.All",
        "User.Write.All",
        "Group.Create",
        "Directory.AccessAsUser.All",
        "Mail.Read",
        "Custom.Unapproved.Read",
        "https://graph.microsoft.com/User.EnableDisableAccount.All",
        "https://graph.microsoft.com/BitlockerKey.Read.All",
    ],
)
def test_strict_allowlist_blocks_unapproved_or_write_scopes(disallowed_scope: str) -> None:
    assert is_write_or_broad_scope(disallowed_scope)
    token = _make_fake_jwt({"roles": [disallowed_scope]})
    with pytest.raises(GraphPermissionGuardrailError):
        validate_readonly_token(token, strict_readonly=True)


def test_collect_snapshot_selects_alternative_names_and_expands_beta_agents() -> None:
    seen_sp_select: list[str] = []
    seen_beta_requests: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.startswith(f"{GRAPH_V1_BASE}/organization"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "11111111-2222-4333-8444-555555555555",
                            "displayName": "Severn Valley Logistics Ltd",
                            "verifiedDomains": [
                                {"name": "severnvalleylogistics.example", "isDefault": True}
                            ],
                        }
                    ]
                },
            )
        if url.startswith(f"{GRAPH_V1_BASE}/subscribedSkus"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "skuPartNumber": "SPE_E5",
                            "capabilityStatus": "Enabled",
                            "servicePlans": [
                                {
                                    "servicePlanName": "AAD_PREMIUM_P2",
                                    "provisioningStatus": "Success",
                                }
                            ],
                        }
                    ]
                },
            )
        if url.startswith(f"{GRAPH_V1_BASE}/directoryRoles"):
            return httpx.Response(200, json={"value": []})
        if url.startswith(f"{GRAPH_V1_BASE}/users"):
            return httpx.Response(200, json={"value": []})
        if url.startswith(f"{GRAPH_V1_BASE}/applications"):
            return httpx.Response(200, json={"value": []})
        if url.startswith(f"{GRAPH_BETA_BASE}/reports/servicePrincipalSignInActivities"):
            return httpx.Response(200, json={"value": []})
        if url.startswith(f"{GRAPH_BETA_BASE}/servicePrincipals"):
            seen_beta_requests.append((url, request.headers.get("ConsistencyLevel")))
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "ag-001",
                            "appId": "ag-app-001",
                            "displayName": "Severn Agent",
                            "accountEnabled": True,
                            "autonomousExecution": True,
                            "owners": [{"id": "owner-1"}],
                            "sponsors": [{"id": "sponsor-1"}],
                        }
                    ]
                },
            )
        if url.startswith(f"{GRAPH_V1_BASE}/servicePrincipals/"):
            return httpx.Response(200, json={"value": []})
        if url.startswith(f"{GRAPH_V1_BASE}/servicePrincipals"):
            seen_sp_select.append(url)
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "mi-uami-1",
                            "appId": "mi-uami-app-1",
                            "displayName": "uami-severn-etl",
                            "servicePrincipalType": "ManagedIdentity",
                            "accountEnabled": True,
                            "alternativeNames": [
                                "isExplicit=True",
                                "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-etl/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uami-severn-etl",
                            ],
                            "owners": [],
                        },
                        {
                            "id": "mi-sami-1",
                            "appId": "mi-sami-app-1",
                            "displayName": "sami-severn-func",
                            "servicePrincipalType": "ManagedIdentity",
                            "accountEnabled": True,
                            "alternativeNames": [
                                "isExplicit=False",
                                "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-func/providers/Microsoft.Web/sites/func-app",
                            ],
                            "owners": [],
                        },
                    ]
                },
            )
        if url.startswith(f"{GRAPH_V1_BASE}/oauth2PermissionGrants"):
            return httpx.Response(200, json={"value": []})
        return httpx.Response(404)

    with ReadOnlyGraphClient(
        access_token=READ_ONLY_TOKEN,
        transport=httpx.MockTransport(handler),
        sleep_fn=lambda _: None,
    ) as client:
        snapshot = client.collect_snapshot()

    assert seen_sp_select and "alternativeNames" in seen_sp_select[0]
    by_id = {mi.id: mi for mi in snapshot.managed_identities}
    assert by_id["mi-uami-1"].identity_type.value == "UserAssigned"
    assert by_id["mi-uami-1"].azure_resource_id.startswith("/subscriptions/")
    assert by_id["mi-sami-1"].identity_type.value == "SystemAssigned"

    assert len(seen_beta_requests) == 1
    beta_url, consistency_hdr = seen_beta_requests[0]
    assert "$expand=owners,sponsors" in beta_url
    assert "$count=true" in beta_url
    assert consistency_hdr == "eventual"
    assert len(snapshot.agent_blueprints) == 1
    assert snapshot.agent_blueprints[0].owner_ids == ("owner-1",)
    assert snapshot.agent_blueprints[0].sponsor_user_ids == ("sponsor-1",)
    assert snapshot.metadata.sign_in_telemetry_available is True
    assert snapshot.metadata.entra_p2_enabled is True


def test_collect_snapshot_beta_agent_expand_fallback_without_crash() -> None:
    beta_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.startswith(f"{GRAPH_V1_BASE}/organization"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "11111111-2222-4333-8444-555555555555",
                            "displayName": "Severn Valley Logistics Ltd",
                            "verifiedDomains": [
                                {"name": "severnvalleylogistics.example", "isDefault": True}
                            ],
                        }
                    ]
                },
            )
        if url.startswith(f"{GRAPH_V1_BASE}/subscribedSkus"):
            return httpx.Response(200, json={"value": []})
        if url.startswith(f"{GRAPH_V1_BASE}/directoryRoles"):
            return httpx.Response(200, json={"value": []})
        if url.startswith(f"{GRAPH_V1_BASE}/users"):
            return httpx.Response(200, json={"value": []})
        if url.startswith(f"{GRAPH_V1_BASE}/applications"):
            return httpx.Response(200, json={"value": []})
        if url.startswith(f"{GRAPH_BETA_BASE}/reports/servicePrincipalSignInActivities"):
            return httpx.Response(403, json={"error": {"message": "Licence required"}})
        if url.startswith(f"{GRAPH_BETA_BASE}/servicePrincipals"):
            beta_urls.append(url)
            if "$expand=" in url:
                return httpx.Response(400, json={"error": {"message": "Unsupported expand"}})
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "ag-fallback-1",
                            "appId": "ag-fallback-app-1",
                            "displayName": "Fallback Agent",
                            "accountEnabled": True,
                        }
                    ]
                },
            )
        if url.startswith(f"{GRAPH_V1_BASE}/servicePrincipals"):
            return httpx.Response(200, json={"value": []})
        if url.startswith(f"{GRAPH_V1_BASE}/oauth2PermissionGrants"):
            return httpx.Response(200, json={"value": []})
        return httpx.Response(404)

    with ReadOnlyGraphClient(
        access_token=READ_ONLY_TOKEN,
        transport=httpx.MockTransport(handler),
        sleep_fn=lambda _: None,
    ) as client:
        snapshot = client.collect_snapshot()
        warnings = list(client.warnings)

    assert len(beta_urls) == 2
    assert "$expand=owners,sponsors" in beta_urls[0]
    assert "$expand=" not in beta_urls[1]
    assert len(snapshot.agent_blueprints) == 1
    assert snapshot.agent_blueprints[0].id == "ag-fallback-1"
    assert snapshot.metadata.collection_status.get("agent_identities") == "degraded_no_expand"
    assert snapshot.metadata.sign_in_telemetry_available is False
    assert snapshot.metadata.entra_p2_enabled is False
    assert any("$expand" in w for w in warnings)
