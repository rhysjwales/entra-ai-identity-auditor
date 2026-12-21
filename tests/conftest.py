"""Shared pytest fixtures for Entra AI Identity Threat Auditor tests."""

from datetime import UTC, datetime

import pytest

from entra_ai_audit.ingest.loader import load_demo_snapshot
from entra_ai_audit.models.entities import HumanUser, ServicePrincipal
from entra_ai_audit.models.snapshot import TenantMetadata, TenantSnapshot

AS_OF = datetime(2026, 6, 15, 0, 0, 0, tzinfo=UTC)
GRAPH_ID = "20000000-0000-4000-8000-000000000001"
ACTIVE_USER_ID = "10000000-0000-4000-8000-000000000002"
DISABLED_USER_ID = "10000000-0000-4000-8000-000000000005"


@pytest.fixture
def demo_snapshot() -> TenantSnapshot:
    """Return the loaded bundled Severn Valley Logistics Ltd demo snapshot."""
    return load_demo_snapshot()


@pytest.fixture
def base_metadata() -> TenantMetadata:
    """Return deterministic synthetic metadata for unit tests."""
    return TenantMetadata(
        tenant_id="11111111-2222-4333-8444-555555555555",
        tenant_display_name="Severn Valley Logistics Ltd",
        primary_domain="severnvalleylogistics.example",
        as_of_date=AS_OF,
        source_mode="offline_snapshot",
    )


@pytest.fixture
def graph_resource_sp() -> ServicePrincipal:
    """Return the Microsoft Graph resource API service principal."""
    return ServicePrincipal(
        id=GRAPH_ID,
        app_id="00000003-0000-0000-c000-000000000000",
        display_name="Microsoft Graph",
        verified_publisher=True,
        tags=("ResourceApi",),
    )


@pytest.fixture
def base_users() -> tuple[HumanUser, HumanUser]:
    """Return one active and one disabled synthetic human user."""
    active = HumanUser(
        id=ACTIVE_USER_ID,
        user_principal_name="admin.security@severnvalleylogistics.example",
        display_name="Security Administrator",
        account_enabled=True,
        is_privileged=True,
        directory_roles=("Security Administrator",),
    )
    disabled = HumanUser(
        id=DISABLED_USER_ID,
        user_principal_name="former.admin@severnvalleylogistics.example",
        display_name="Former IT Administrator",
        account_enabled=False,
    )
    return active, disabled
