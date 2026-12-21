"""Permission assignment, OAuth2 consent grant, and graph edge models."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .entities import ensure_utc
from .enums import ConsentType, EdgeType, PrincipalType


class OAuth2PermissionGrant(BaseModel):
    """Delegated OAuth2 permission grant recorded in Entra ID."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(..., min_length=1)
    client_id: str = Field(
        ..., min_length=1, description="Object ID of requesting SP or AgentBlueprint."
    )
    consent_type: ConsentType
    principal_id: str | None = Field(
        default=None,
        description="Human user ID when consent_type is Principal; null when AllPrincipals.",
    )
    resource_id: str = Field(
        ..., min_length=1, description="Object ID of target resource SP (e.g. Graph)."
    )
    scope: str = Field(default="", description="Space-delimited OAuth2 delegated scopes.")

    @property
    def scopes(self) -> tuple[str, ...]:
        return tuple(sorted({s.strip() for s in self.scope.split() if s.strip()}))


class AppRoleAssignment(BaseModel):
    """Application permission (app role) assignment against a resource API."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(..., min_length=1)
    principal_id: str = Field(..., min_length=1)
    principal_type: PrincipalType
    resource_id: str = Field(..., min_length=1)
    app_role_id: str = Field(..., min_length=1)
    app_role_value: str = Field(
        ..., min_length=1, description="e.g. RoleManagement.ReadWrite.Directory"
    )
    created_date_time: datetime | None = None

    @field_validator("created_date_time")
    @classmethod
    def _normalise_utc(cls, value: datetime | None) -> datetime | None:
        return ensure_utc(value)


class PermissionEdge(BaseModel):
    """Directed edge used by the deterministic BFS attack-path engine."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_id: str
    source_name: str
    source_type: PrincipalType
    target_id: str
    target_name: str
    target_type: PrincipalType
    edge_type: EdgeType
    permission: str = Field(
        default="", description="Role value, delegated scope, or delegation label."
    )
    consent_type: ConsentType | None = None
    is_privileged: bool = False
    evidence_ref: str = Field(default="", description="Source record ID for traceability.")
