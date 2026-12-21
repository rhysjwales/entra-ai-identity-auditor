"""Audit finding, governance control mapping, scoring, and report models."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .entities import ensure_utc
from .enums import PrincipalType, RiskCategory, Severity
from .permissions import PermissionEdge


class ControlMapping(BaseModel):
    """Governance framework mapping entry attached to an audit finding."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    framework: str = Field(..., min_length=1)
    control_id: str = Field(..., min_length=1)
    control_name: str = Field(..., min_length=1)
    citation: str = Field(default="")
    verification_note: str = Field(default="")


class AuditFinding(BaseModel):
    """Single deterministic finding produced by an NHI detection rule."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    finding_id: str = Field(..., min_length=1)
    rule_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    severity: Severity
    category: RiskCategory
    subject_id: str = Field(..., min_length=1)
    subject_name: str = Field(..., min_length=1)
    subject_type: PrincipalType
    summary: str = Field(..., min_length=1)
    attack_path: tuple[str, ...] = ()
    attack_edges: tuple[PermissionEdge, ...] = ()
    control_mappings: tuple[ControlMapping, ...] = ()
    remediation_id: str = Field(..., min_length=1)
    evidence: dict[str, Any] = Field(default_factory=dict)


class CategoryScore(BaseModel):
    """Capped residual risk sub-score for a single governance category."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    category: RiskCategory
    raw_score: int = Field(..., ge=0)
    capped_score: int = Field(..., ge=0)
    cap: int = Field(..., gt=0)
    finding_count: int = Field(..., ge=0)


class TenantRiskSummary(BaseModel):
    """Aggregated deterministic 0 to 100 risk score and severity summary."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    risk_score: int = Field(..., ge=0, le=100)
    grade: str = Field(..., min_length=1, max_length=2)
    posture_rating: str = Field(..., min_length=1)
    recommended_action_window: str = Field(..., min_length=1)
    total_findings: int = Field(..., ge=0)
    severity_counts: dict[str, int]
    category_scores: tuple[CategoryScore, ...]


class InventorySummary(BaseModel):
    """Counts of audited identities and permission records in the snapshot."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    users: int = Field(..., ge=0)
    service_principals: int = Field(..., ge=0)
    managed_identities: int = Field(..., ge=0)
    agent_blueprints: int = Field(..., ge=0)
    oauth2_permission_grants: int = Field(..., ge=0)
    app_role_assignments: int = Field(..., ge=0)


class AuditReport(BaseModel):
    """Complete deterministic output of an offline Entra AI identity audit."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_version: str
    schema_version: str = "1.0.0"
    tenant_id: str
    tenant_display_name: str
    primary_domain: str
    as_of_date: datetime
    source_mode: str
    generated_at_utc: datetime
    inventory: InventorySummary
    risk_summary: TenantRiskSummary
    findings: tuple[AuditFinding, ...]
    standards_note: str

    @field_validator("as_of_date", "generated_at_utc")
    @classmethod
    def _normalise_utc(cls, value: datetime) -> datetime:
        normalised = ensure_utc(value)
        assert normalised is not None
        return normalised
