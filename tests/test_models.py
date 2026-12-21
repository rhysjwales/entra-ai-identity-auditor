"""Unit tests for Pydantic v2 core data models and validation constraints."""

from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from entra_ai_audit.models.entities import Credential, HumanUser, ServicePrincipal
from entra_ai_audit.models.enums import ConsentType, CredentialType
from entra_ai_audit.models.permissions import OAuth2PermissionGrant
from entra_ai_audit.models.snapshot import TenantMetadata, TenantSnapshot


def test_credential_rejects_inverted_window() -> None:
    start = datetime(2026, 6, 1, tzinfo=UTC)
    with pytest.raises(ValidationError, match="end_date_time must be strictly after"):
        Credential(
            key_id="cred-1",
            credential_type=CredentialType.SECRET,
            start_date_time=start,
            end_date_time=start,
        )


def test_credential_normalises_naive_and_offset_datetimes_to_utc() -> None:
    bst = timezone(timedelta(hours=1))
    cred = Credential(
        key_id="cred-utc",
        credential_type=CredentialType.CERTIFICATE,
        start_date_time=datetime(2026, 1, 1, 12, 0, 0),
        end_date_time=datetime(2026, 7, 1, 13, 0, 0, tzinfo=bst),
    )
    assert cred.start_date_time.tzinfo == UTC
    assert cred.end_date_time.tzinfo == UTC
    assert cred.end_date_time.hour == 12
    assert cred.lifetime_days == 181


def test_oauth2_permission_grant_scopes_sorted_and_unique() -> None:
    grant = OAuth2PermissionGrant(
        id="g-1",
        client_id="sp-1",
        consent_type=ConsentType.ALL_PRINCIPALS,
        resource_id="res-1",
        scope="  Mail.Read   Files.Read.All  Mail.Read  ",
    )
    assert grant.scopes == ("Files.Read.All", "Mail.Read")


def test_tenant_snapshot_rejects_duplicate_entity_ids(base_metadata: TenantMetadata) -> None:
    dup_id = "90000000-0000-4000-8000-000000000099"
    user = HumanUser(
        id=dup_id,
        user_principal_name="user.one@severnvalleylogistics.example",
        display_name="User One",
    )
    sp = ServicePrincipal(
        id=dup_id,
        app_id="app-dup",
        display_name="Colliding SP",
    )
    with pytest.raises(ValidationError, match="Duplicate entity IDs"):
        TenantSnapshot(
            metadata=base_metadata,
            users=(user,),
            service_principals=(sp,),
        )


def test_models_forbid_extra_fields_and_are_frozen() -> None:
    with pytest.raises(ValidationError):
        HumanUser(
            id="u-extra",
            user_principal_name="extra@severnvalleylogistics.example",
            display_name="Extra",
            unknown_field="boom",  # type: ignore[call-arg]
        )

    user = HumanUser(
        id="u-frozen",
        user_principal_name="frozen@severnvalleylogistics.example",
        display_name="Frozen User",
    )
    with pytest.raises(ValidationError):
        user.display_name = "Mutated"  # type: ignore[misc]
