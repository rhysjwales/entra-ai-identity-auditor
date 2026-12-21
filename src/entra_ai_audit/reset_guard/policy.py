"""Policy tier configuration loader and check evaluator for Helpdesk Reset Guard."""

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from entra_ai_audit.models.enums import ResetTier, VerificationMethod, VerificationOutcome
from entra_ai_audit.models.reset_guard import ResetPolicyConfig, ResetTierPolicy


class PolicyError(Exception):
    """Raised when a reset-guard policy file cannot be read or validated."""


_STEP_UP_METHOD_ALIASES: dict[str, VerificationMethod] = {
    "fido2": VerificationMethod.FIDO2_STEP_UP,
    "fido2_step_up": VerificationMethod.FIDO2_STEP_UP,
    "fido2-step-up": VerificationMethod.FIDO2_STEP_UP,
    "hardware": VerificationMethod.FIDO2_STEP_UP,
    "hardware_key": VerificationMethod.FIDO2_STEP_UP,
    "security_key": VerificationMethod.FIDO2_STEP_UP,
    "passkey": VerificationMethod.FIDO2_STEP_UP,
    "out_of_band_token": VerificationMethod.OUT_OF_BAND_TOKEN,
    "out-of-band-token": VerificationMethod.OUT_OF_BAND_TOKEN,
    "out_of_band": VerificationMethod.OUT_OF_BAND_TOKEN,
    "oob": VerificationMethod.OUT_OF_BAND_TOKEN,
}


def default_reset_policy() -> ResetPolicyConfig:
    """Return the default UK SME anti-deepfake verification policy."""
    return ResetPolicyConfig(
        schema_version="1.0.0",
        tiers={
            ResetTier.STANDARD: ResetTierPolicy(
                description=(
                    "Standard user resets: at least 2 independent out-of-band checks "
                    "(Entra Verified ID or out-of-band token, plus independent manager "
                    "callback) and directory contact confirmation."
                ),
                require_directory_contact_confirmation=True,
                min_independent_checks=2,
                required_all=(VerificationMethod.MANAGER_CALLBACK,),
                required_any_one_of=(
                    VerificationMethod.ENTRA_VERIFIED_ID,
                    VerificationMethod.OUT_OF_BAND_TOKEN,
                ),
            ),
            ResetTier.PRIVILEGED: ResetTierPolicy(
                description=(
                    "Privileged and administrator resets (aligned with UK Cyber Essentials "
                    "v3.3 Danzell User access control and passwordless authentication): "
                    "requires all 3 checks (Entra Verified ID, independent manager or "
                    "peer-admin callback, and FIDO2/hardware step-up verification) plus "
                    "directory contact confirmation."
                ),
                require_directory_contact_confirmation=True,
                min_independent_checks=3,
                required_all=(
                    VerificationMethod.ENTRA_VERIFIED_ID,
                    VerificationMethod.FIDO2_STEP_UP,
                ),
                required_any_one_of=(
                    VerificationMethod.MANAGER_CALLBACK,
                    VerificationMethod.PEER_ADMIN_CALLBACK,
                ),
            ),
        },
    )


def load_policy(policy_path: Path) -> ResetPolicyConfig:
    """Load and validate a ResetPolicyConfig JSON file."""
    if not policy_path.is_file():
        raise PolicyError(f"Reset policy file not found: '{policy_path}'")
    try:
        raw = policy_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"Failed to read reset policy file '{policy_path}': {exc}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PolicyError(f"Malformed JSON in reset policy '{policy_path}': {exc}") from exc
    try:
        return ResetPolicyConfig.model_validate(payload)
    except ValidationError as exc:
        raise PolicyError(f"Invalid reset policy schema in '{policy_path}': {exc}") from exc


def write_policy(policy_path: Path, policy: ResetPolicyConfig) -> Path:
    """Write a canonical formatted ResetPolicyConfig JSON file."""
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(
        policy.model_dump(mode="json"),
        indent=2,
        sort_keys=True,
        ensure_ascii=False,
    )
    policy_path.write_text(f"{rendered}\n", encoding="utf-8")
    return policy_path


def normalise_step_up_method(raw: str | None) -> tuple[VerificationMethod | None, str | None]:
    """Resolve a user-supplied step-up method name to a VerificationMethod.

    Returns ``(method, None)`` when recognised, ``(None, None)`` when omitted,
    or ``(None, raw)`` when an unapproved or weak method (such as SMS or voice)
    was supplied.
    """
    if raw is None or not raw.strip():
        return None, None
    key = raw.strip().lower()
    resolved = _STEP_UP_METHOD_ALIASES.get(key)
    if resolved is not None:
        return resolved, None
    return None, raw.strip()


@dataclass(frozen=True)
class PolicyEvaluationResult:
    """Deterministic outcome of evaluating a reset request against a policy tier."""

    outcome: VerificationOutcome
    checks_required: tuple[VerificationMethod, ...]
    checks_completed: tuple[VerificationMethod, ...]
    denial_reason: str | None = None


def _ordered_unique(methods: Iterable[VerificationMethod]) -> tuple[VerificationMethod, ...]:
    seen: set[VerificationMethod] = set()
    ordered: list[VerificationMethod] = []
    for method in methods:
        if method not in seen:
            seen.add(method)
            ordered.append(method)
    return tuple(ordered)


def evaluate_reset_policy(
    policy: ResetPolicyConfig,
    tier: ResetTier,
    *,
    checks_completed: Iterable[VerificationMethod],
    directory_contact_confirmed: bool,
    rejected_step_up_method: str | None = None,
) -> PolicyEvaluationResult:
    """Evaluate verification checks against the configured policy tier."""
    tier_policy = policy.tiers.get(tier)
    if tier_policy is None:
        raise PolicyError(f"Policy tier '{tier.value}' is not defined in reset policy.")

    completed = _ordered_unique(checks_completed)
    completed_set = set(completed)
    required = _ordered_unique((*tier_policy.required_all, *tier_policy.required_any_one_of))

    failures: list[str] = []

    if tier_policy.require_directory_contact_confirmation and not directory_contact_confirmed:
        failures.append(
            "Directory contact confirmation is required (callback details must be "
            "sourced from Entra ID or HRIS, never from the caller)."
        )

    if rejected_step_up_method is not None:
        failures.append(
            f"Unsupported or non-phishing-resistant step-up method "
            f"'{rejected_step_up_method}' is not permitted."
        )

    missing_all = [m.value for m in tier_policy.required_all if m not in completed_set]
    if missing_all:
        failures.append(f"Missing mandatory check(s): {', '.join(missing_all)}.")

    if tier_policy.required_any_one_of and not any(
        m in completed_set for m in tier_policy.required_any_one_of
    ):
        options = " or ".join(m.value for m in tier_policy.required_any_one_of)
        failures.append(f"At least one of [{options}] is required.")

    if len(completed_set) < tier_policy.min_independent_checks:
        failures.append(
            f"Tier '{tier.value}' requires at least {tier_policy.min_independent_checks} "
            f"independent out-of-band check(s); only {len(completed_set)} completed."
        )

    if failures:
        return PolicyEvaluationResult(
            outcome=VerificationOutcome.DENIED,
            checks_required=required,
            checks_completed=completed,
            denial_reason=" ".join(failures),
        )

    return PolicyEvaluationResult(
        outcome=VerificationOutcome.APPROVED,
        checks_required=required,
        checks_completed=completed,
        denial_reason=None,
    )
