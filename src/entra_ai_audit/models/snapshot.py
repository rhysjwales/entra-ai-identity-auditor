"""Tenant metadata and full offline TenantSnapshot Pydantic v2 models."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .entities import (
    AgentBlueprint,
    ConditionalAccessPolicy,
    DirectoryRoleAssignment,
    HumanUser,
    ManagedIdentity,
    RoleActivationPolicy,
    SecurityGroup,
    ServicePrincipal,
    UserAuthMethodSummary,
    ensure_utc,
)
from .permissions import AppRoleAssignment, OAuth2PermissionGrant


class TenantMetadata(BaseModel):
    """Metadata and deterministic evaluation timestamp for an Entra snapshot."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: str = Field(..., min_length=1)
    tenant_display_name: str = Field(..., min_length=1)
    primary_domain: str = Field(..., min_length=3)
    as_of_date: datetime
    source_mode: str = Field(default="offline_snapshot")
    schema_version: str = Field(default="1.0.0")
    sign_in_telemetry_available: bool = Field(default=True)
    entra_p2_enabled: bool | None = Field(default=None)
    workload_id_premium_enabled: bool | None = Field(default=None)
    security_defaults_enabled: bool | None = Field(default=None)
    collection_status: dict[str, str] = Field(default_factory=dict)

    @field_validator("as_of_date")
    @classmethod
    def _normalise_utc(cls, value: datetime) -> datetime:
        normalised = ensure_utc(value)
        assert normalised is not None
        return normalised


class TenantSnapshot(BaseModel):
    """Immutable point-in-time Entra ID identity and permissions graph snapshot."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    metadata: TenantMetadata
    users: tuple[HumanUser, ...] = ()
    service_principals: tuple[ServicePrincipal, ...] = ()
    managed_identities: tuple[ManagedIdentity, ...] = ()
    agent_blueprints: tuple[AgentBlueprint, ...] = ()
    oauth2_permission_grants: tuple[OAuth2PermissionGrant, ...] = ()
    app_role_assignments: tuple[AppRoleAssignment, ...] = ()
    groups: tuple[SecurityGroup, ...] = ()
    role_assignments: tuple[DirectoryRoleAssignment, ...] = ()
    role_policies: tuple[RoleActivationPolicy, ...] = ()
    conditional_access_policies: tuple[ConditionalAccessPolicy, ...] = ()
    auth_methods: tuple[UserAuthMethodSummary, ...] = ()

    @model_validator(mode="after")
    def _validate_unique_entity_ids(self) -> "TenantSnapshot":
        seen: set[str] = set()
        duplicates: list[str] = []
        for group in (
            self.users,
            self.service_principals,
            self.managed_identities,
            self.agent_blueprints,
            self.groups,
            self.conditional_access_policies,
        ):
            for entity in group:
                if entity.id in seen:
                    duplicates.append(entity.id)
                seen.add(entity.id)
        if duplicates:
            unique_dups = ", ".join(sorted(set(duplicates)))
            raise ValueError(f"Duplicate entity IDs found across tenant snapshot: {unique_dups}")
        return self
