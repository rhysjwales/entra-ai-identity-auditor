"""Core Entra ID principal and credential Pydantic v2 models."""

from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .enums import CredentialType, ManagedIdentityType, TrustTier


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
