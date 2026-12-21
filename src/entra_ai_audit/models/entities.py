"""Core Entra ID principal, group, PIM, Conditional Access, and credential models."""

from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .enums import (
    ConditionalAccessState,
    CredentialType,
    ManagedIdentityType,
    PrincipalType,
    RoleAssignmentKind,
    TrustTier,
)


def ensure_utc(value: datetime | None) -> datetime | None:
    """Normalise naive or offset-aware timestamps to UTC."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _require_utc(value: datetime) -> datetime:
    normalised = ensure_utc(value)
    assert normalised is not None
    return normalised


class Credential(BaseModel):
    """Client secret or certificate attached to a non-human identity."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    key_id: str = Field(..., min_length=1, description="Unique Entra keyId GUID.")
    display_name: str = Field(default="", description="Human-readable credential label.")
    credential_type: CredentialType
    start_date_time: datetime
    end_date_time: datetime
    custom_key_identifier: str | None = None

    @field_validator("start_date_time", "end_date_time")
    @classmethod
    def _normalise_utc(cls, value: datetime) -> datetime:
        return _require_utc(value)

    @model_validator(mode="after")
    def _validate_window(self) -> "Credential":
        if self.end_date_time <= self.start_date_time:
            raise ValueError("end_date_time must be strictly after start_date_time")
        return self

    @property
    def lifetime_days(self) -> int:
        return (self.end_date_time - self.start_date_time).days

    def age_days(self, as_of: datetime) -> int:
        return max(0, (_require_utc(as_of) - self.start_date_time).days)

    def days_until_expiry(self, as_of: datetime) -> int:
        return (self.end_date_time - _require_utc(as_of)).days

    def is_expired(self, as_of: datetime) -> bool:
        return self.end_date_time < _require_utc(as_of)

    def is_expiring_soon(self, as_of: datetime, window_days: int = 30) -> bool:
        remaining = self.days_until_expiry(as_of)
        return 0 <= remaining <= window_days


class HumanUser(BaseModel):
    """Human directory account in Entra ID."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(..., min_length=1)
    user_principal_name: str = Field(..., min_length=3)
    display_name: str = Field(..., min_length=1)
    account_enabled: bool = True
    is_privileged: bool = False
    directory_roles: tuple[str, ...] = ()
    mfa_registered: bool = True
    fido2_registered: bool = False
    department: str = ""
    user_type: str = Field(default="Member")
    on_premises_sync_enabled: bool = False
    is_break_glass: bool = False
    last_sign_in_date_time: datetime | None = None

    @field_validator("last_sign_in_date_time")
    @classmethod
    def _normalise_signin(cls, value: datetime | None) -> datetime | None:
        return ensure_utc(value)


class ServicePrincipal(BaseModel):
    """Entra ID service principal representing an application or resource API."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(..., min_length=1, description="Object ID in the tenant.")
    app_id: str = Field(..., min_length=1, description="Application (client) ID.")
    display_name: str = Field(..., min_length=1)
    service_principal_type: str = Field(default="Application")
    account_enabled: bool = True
    verified_publisher: bool = False
    publisher_name: str | None = None
    app_owner_organization_id: str | None = None
    sign_in_audience: str = Field(default="AzureADMyOrg")
    owner_ids: tuple[str, ...] = ()
    credentials: tuple[Credential, ...] = ()
    tags: tuple[str, ...] = ()
    created_date_time: datetime | None = None
    last_sign_in_date_time: datetime | None = None

    @field_validator("created_date_time", "last_sign_in_date_time")
    @classmethod
    def _normalise_dates(cls, value: datetime | None) -> datetime | None:
        return ensure_utc(value)

    @property
    def is_resource_api(self) -> bool:
        return "ResourceApi" in self.tags


class ManagedIdentity(BaseModel):
    """Azure system-assigned or user-assigned managed identity in Entra ID."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(..., min_length=1)
    app_id: str = Field(..., min_length=1)
    display_name: str = Field(..., min_length=1)
    identity_type: ManagedIdentityType
    azure_resource_id: str = Field(..., min_length=1)
    account_enabled: bool = True
    owner_ids: tuple[str, ...] = ()
    created_date_time: datetime | None = None
    last_sign_in_date_time: datetime | None = None

    @field_validator("created_date_time", "last_sign_in_date_time")
    @classmethod
    def _normalise_dates(cls, value: datetime | None) -> datetime | None:
        return ensure_utc(value)


class AgentBlueprint(BaseModel):
    """Entra Agent ID / AI agent blueprint or derived autonomous agent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(..., min_length=1, description="Object ID of the agent identity.")
    blueprint_id: str = Field(..., min_length=1, description="Logical blueprint identifier.")
    app_id: str = Field(..., min_length=1)
    display_name: str = Field(..., min_length=1)
    publisher_verified: bool = False
    trust_tier: TrustTier = TrustTier.UNVERIFIED
    parent_principal_id: str | None = Field(
        default=None,
        description="Parent ServicePrincipal ID through which permissions may be delegated/inherited.",
    )
    delegated_from_blueprint_id: str | None = Field(
        default=None,
        description="Parent AgentBlueprint ID from which this child agent derives authority.",
    )
    child_agent_ids: tuple[str, ...] = ()
    sponsor_user_ids: tuple[str, ...] = ()
    owner_ids: tuple[str, ...] = ()
    autonomous_execution: bool = False
    tool_scopes: tuple[str, ...] = ()
    credentials: tuple[Credential, ...] = ()
    account_enabled: bool = True
    created_date_time: datetime | None = None
    last_sign_in_date_time: datetime | None = None

    @field_validator("created_date_time", "last_sign_in_date_time")
    @classmethod
    def _normalise_dates(cls, value: datetime | None) -> datetime | None:
        return ensure_utc(value)


class SecurityGroup(BaseModel):
    """Microsoft Entra ID or hybrid on-premises synced security group."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(..., min_length=1)
    display_name: str = Field(..., min_length=1)
    is_role_assignable: bool = False
    is_dynamic: bool = False
    membership_rule: str | None = None
    membership_rule_processing_state: str | None = None
    on_premises_sync_enabled: bool = False
    on_premises_sam_account_name: str | None = None
    member_ids: tuple[str, ...] = ()
    owner_ids: tuple[str, ...] = ()
    assigned_roles: tuple[str, ...] = ()
    assigned_app_ids: tuple[str, ...] = ()
    created_date_time: datetime | None = None
    last_activity_date_time: datetime | None = None

    @field_validator("created_date_time", "last_activity_date_time")
    @classmethod
    def _normalise_group_dates(cls, value: datetime | None) -> datetime | None:
        return ensure_utc(value)


class DirectoryRoleAssignment(BaseModel):
    """Entra ID directory role assignment (standing active or PIM eligible)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(..., min_length=1)
    principal_id: str = Field(..., min_length=1)
    principal_type: PrincipalType = PrincipalType.HUMAN_USER
    role_name: str = Field(..., min_length=1)
    role_definition_id: str = Field(default="")
    assignment_kind: RoleAssignmentKind = RoleAssignmentKind.ACTIVE
    start_date_time: datetime | None = None
    end_date_time: datetime | None = None
    is_break_glass: bool = False

    @field_validator("start_date_time", "end_date_time")
    @classmethod
    def _normalise_role_dates(cls, value: datetime | None) -> datetime | None:
        return ensure_utc(value)


class RoleActivationPolicy(BaseModel):
    """Entra ID PIM role activation policy settings for a directory role."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    role_name: str = Field(..., min_length=1)
    role_definition_id: str = Field(default="")
    requires_mfa: bool = False
    requires_phishing_resistant_mfa: bool = False
    requires_auth_context: bool = False
    requires_approval: bool = False
    max_activation_duration_hours: float = Field(default=8.0, gt=0)
    requires_justification: bool = True


class ConditionalAccessPolicy(BaseModel):
    """Microsoft Entra Conditional Access policy snapshot model."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(..., min_length=1)
    display_name: str = Field(..., min_length=1)
    state: ConditionalAccessState = ConditionalAccessState.ENABLED
    include_users: tuple[str, ...] = ()
    exclude_users: tuple[str, ...] = ()
    include_groups: tuple[str, ...] = ()
    exclude_groups: tuple[str, ...] = ()
    include_roles: tuple[str, ...] = ()
    exclude_roles: tuple[str, ...] = ()
    include_applications: tuple[str, ...] = ()
    exclude_applications: tuple[str, ...] = ()
    client_app_types: tuple[str, ...] = ()
    grant_controls: tuple[str, ...] = ()
    authentication_strength: str | None = None
    user_risk_levels: tuple[str, ...] = ()
    sign_in_risk_levels: tuple[str, ...] = ()
    include_locations: tuple[str, ...] = ()
    exclude_locations: tuple[str, ...] = ()
    targets_workload_identities: bool = False
    include_service_principals: tuple[str, ...] = ()
    exclude_service_principals: tuple[str, ...] = ()


class UserAuthMethodSummary(BaseModel):
    """Per-user registered authentication methods summary."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    user_id: str = Field(..., min_length=1)
    user_principal_name: str = Field(default="")
    display_name: str = Field(default="")
    methods_registered: tuple[str, ...] = ()
    is_privileged: bool = False
    default_method: str | None = None
