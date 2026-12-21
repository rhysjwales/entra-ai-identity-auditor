"""Stage 2 schema stub for the Helpdesk Reset Guard tamper-evident ledger."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .entities import ensure_utc
from .enums import ResetTier, VerificationMethod, VerificationOutcome


class ResetVerificationRecord(BaseModel):
    """Single tamper-evident append-only entry in reset-audit.jsonl."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = Field(default="1.0.0")
    sequence: int = Field(..., ge=1, description="Monotonically increasing 1-based log index.")
    timestamp_utc: datetime
    ticket_id: str = Field(..., min_length=1, max_length=64)
    operator_id: str = Field(..., min_length=1, max_length=128)
    target_user_id: str = Field(..., min_length=1)
    target_upn: str = Field(..., min_length=3)
    policy_tier: ResetTier
    checks_required: tuple[VerificationMethod, ...]
    checks_completed: tuple[VerificationMethod, ...]
    directory_contact_confirmed: bool = Field(
        ...,
        description="Operator attested that callback numbers were sourced from Entra/HRIS, never the caller.",
    )
    verified_id_presentation_ref: str | None = None
    manager_callback_ref: str | None = None
    step_up_ref: str | None = None
    outcome: VerificationOutcome
    denial_reason: str | None = None
    prev_hash: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    entry_hash: str = Field(..., pattern=r"^[0-9a-f]{64}$")

    @field_validator("timestamp_utc")
    @classmethod
    def _normalise_utc(cls, value: datetime) -> datetime:
        normalised = ensure_utc(value)
        assert normalised is not None
        return normalised
