"""Append-only SHA-256 hash-chained JSONL ledger for Helpdesk Reset Guard."""

import hashlib
import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from pydantic import ValidationError

from entra_ai_audit.models.entities import ensure_utc
from entra_ai_audit.models.enums import ResetTier, VerificationMethod, VerificationOutcome
from entra_ai_audit.models.reset_guard import ResetPolicyConfig, ResetVerificationRecord
from entra_ai_audit.reset_guard.policy import default_reset_policy, write_policy

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

GENESIS_PREV_HASH: str = "0" * 64
GENESIS_TICKET_ID: str = "GENESIS"
GENESIS_OPERATOR_ID: str = "system-init"
GENESIS_USER_ID: str = "00000000-0000-4000-8000-000000000000"
GENESIS_UPN: str = "genesis@ledger.example"


class ResetGuardError(Exception):
    """Base exception for Helpdesk Reset Guard operations."""


class LedgerExistsError(ResetGuardError):
    """Raised when init is invoked against a non-empty existing audit ledger."""


class LedgerNotInitialisedError(ResetGuardError):
    """Raised when verify attempts to append to a missing or uninitialised audit ledger."""


class LedgerCorruptionError(ResetGuardError):
    """Raised when an audit ledger cannot be appended safely due to corrupt state."""


def _normalise_timestamp(value: datetime | None) -> datetime:
    dt = datetime.now(UTC) if value is None else ensure_utc(value)
    assert dt is not None
    return dt.replace(microsecond=0)


def _format_utc(dt: datetime) -> str:
    normalised = ensure_utc(dt)
    assert normalised is not None
    return normalised.strftime("%Y-%m-%dT%H:%M:%SZ")


def _record_payload_without_hash(
    record_or_data: ResetVerificationRecord | dict[str, Any],
) -> dict[str, Any]:
    if isinstance(record_or_data, ResetVerificationRecord):
        payload: dict[str, Any] = record_or_data.model_dump(mode="json")
        payload["timestamp_utc"] = _format_utc(record_or_data.timestamp_utc)
        # Preserve hash-chain backwards compatibility with v1.0-v1.2 ledgers that
        # predate peer_admin_callback_ref by omitting it when unset (None).
        if payload.get("peer_admin_callback_ref") is None:
            payload.pop("peer_admin_callback_ref", None)
    else:
        payload = dict(record_or_data)
        ts = payload.get("timestamp_utc")
        if isinstance(ts, datetime):
            payload["timestamp_utc"] = _format_utc(ts)
        elif isinstance(ts, str):
            normalised = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
            payload["timestamp_utc"] = _format_utc(datetime.fromisoformat(normalised))

    payload.pop("entry_hash", None)
    return payload


def canonical_payload_bytes(record_or_data: ResetVerificationRecord | dict[str, Any]) -> bytes:
    """Return canonical UTF-8 JSON bytes excluding entry_hash per Section 9.3."""
    payload = _record_payload_without_hash(record_or_data)
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def compute_entry_hash(record_or_data: ResetVerificationRecord | dict[str, Any]) -> str:
    """Compute the deterministic lowercase hex SHA-256 hash of a ledger record."""
    return hashlib.sha256(canonical_payload_bytes(record_or_data)).hexdigest()


def serialise_record(record: ResetVerificationRecord) -> str:
    """Serialise a complete ResetVerificationRecord as a single canonical JSON line."""
    payload = _record_payload_without_hash(record)
    payload["entry_hash"] = record.entry_hash
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


@contextmanager
def _locked_ledger_file(audit_log: Path) -> Iterator[IO[str]]:
    audit_log.parent.mkdir(parents=True, exist_ok=True)
    with audit_log.open("a+", encoding="utf-8") as handle:
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield handle
        finally:
            handle.flush()
            os.fsync(handle.fileno())
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _read_tail_state(handle: IO[str], audit_log: Path) -> tuple[int, str]:
    """Read existing lines under lock and return (next_sequence, prev_hash)."""
    handle.seek(0)
    raw_content = handle.read()
    if not raw_content:
        raise LedgerNotInitialisedError(
            f"Audit ledger '{audit_log}' is empty and has no genesis entry. "
            f"Run 'entra-ai-audit reset-guard init --audit-log {audit_log}' first."
        )

    lines = raw_content.splitlines()
    if not lines:
        raise LedgerNotInitialisedError(
            f"Audit ledger '{audit_log}' is empty and has no genesis entry. "
            f"Run 'entra-ai-audit reset-guard init --audit-log {audit_log}' first."
        )

    last_line = lines[-1]
    if not last_line.strip():
        raise LedgerCorruptionError(
            f"Audit ledger contains a blank trailing line at line {len(lines)}; "
            "run 'entra-ai-audit reset-guard audit-verify' before appending."
        )
    try:
        parsed = json.loads(last_line)
        last_record = ResetVerificationRecord.model_validate(parsed)
    except (json.JSONDecodeError, ValidationError) as exc:
        raise LedgerCorruptionError(
            f"Audit ledger tail record at line {len(lines)} is corrupt: {exc}"
        ) from exc

    if last_record.sequence != len(lines):
        raise LedgerCorruptionError(
            f"Audit ledger sequence mismatch at line {len(lines)}: "
            f"expected sequence {len(lines)}, found {last_record.sequence}."
        )

    expected_hash = compute_entry_hash(parsed)
    if last_record.entry_hash != expected_hash:
        raise LedgerCorruptionError(
            f"Audit ledger tail hash mismatch at line {len(lines)}; "
            "refusing to append to a tampered ledger."
        )

    return last_record.sequence + 1, last_record.entry_hash


def _build_record(
    *,
    sequence: int,
    prev_hash: str,
    timestamp_utc: datetime,
    ticket_id: str,
    operator_id: str,
    target_user_id: str,
    target_upn: str,
    policy_tier: ResetTier,
    checks_required: tuple[VerificationMethod, ...],
    checks_completed: tuple[VerificationMethod, ...],
    directory_contact_confirmed: bool,
    verified_id_presentation_ref: str | None,
    manager_callback_ref: str | None,
    peer_admin_callback_ref: str | None = None,
    step_up_ref: str | None,
    outcome: VerificationOutcome,
    denial_reason: str | None,
) -> ResetVerificationRecord:
    base_data: dict[str, Any] = {
        "schema_version": "1.0.0",
        "sequence": sequence,
        "timestamp_utc": _format_utc(timestamp_utc),
        "ticket_id": ticket_id,
        "operator_id": operator_id,
        "target_user_id": target_user_id,
        "target_upn": target_upn,
        "policy_tier": policy_tier.value,
        "checks_required": [m.value for m in checks_required],
        "checks_completed": [m.value for m in checks_completed],
        "directory_contact_confirmed": directory_contact_confirmed,
        "verified_id_presentation_ref": verified_id_presentation_ref,
        "manager_callback_ref": manager_callback_ref,
        "step_up_ref": step_up_ref,
        "outcome": outcome.value,
        "denial_reason": denial_reason,
        "prev_hash": prev_hash,
    }
    if peer_admin_callback_ref is not None:
        base_data["peer_admin_callback_ref"] = peer_admin_callback_ref
    entry_hash = compute_entry_hash(base_data)
    base_data["entry_hash"] = entry_hash
    return ResetVerificationRecord.model_validate(base_data)


def init_ledger(
    audit_log: Path,
    *,
    policy_path: Path | None = None,
    policy: ResetPolicyConfig | None = None,
    timestamp_utc: datetime | None = None,
) -> tuple[ResetVerificationRecord, Path, bool]:
    """Initialise reset-policy.json and write the genesis entry to reset-audit.jsonl.

    Refuses to overwrite an existing non-empty ledger so historical records cannot
    be destroyed.

    Returns ``(genesis_record, resolved_policy_path, policy_written)``.
    """
    resolved_policy_path = (
        policy_path if policy_path is not None else audit_log.parent / "reset-policy.json"
    )

    with _locked_ledger_file(audit_log) as handle:
        handle.seek(0)
        existing = handle.read()
        if existing:
            raise LedgerExistsError(
                f"Audit ledger '{audit_log}' already exists and is non-empty. "
                "Refusing to overwrite to protect existing audit history."
            )

        ts = _normalise_timestamp(timestamp_utc)
        genesis_record = _build_record(
            sequence=1,
            prev_hash=GENESIS_PREV_HASH,
            timestamp_utc=ts,
            ticket_id=GENESIS_TICKET_ID,
            operator_id=GENESIS_OPERATOR_ID,
            target_user_id=GENESIS_USER_ID,
            target_upn=GENESIS_UPN,
            policy_tier=ResetTier.STANDARD,
            checks_required=(),
            checks_completed=(),
            directory_contact_confirmed=True,
            verified_id_presentation_ref=None,
            manager_callback_ref=None,
            step_up_ref=None,
            outcome=VerificationOutcome.APPROVED,
            denial_reason=None,
        )
        handle.seek(0, os.SEEK_END)
        handle.write(f"{serialise_record(genesis_record)}\n")

    policy_written = False
    if not resolved_policy_path.exists():
        write_policy(resolved_policy_path, policy or default_reset_policy())
        policy_written = True

    return genesis_record, resolved_policy_path, policy_written


def append_verification_record(
    audit_log: Path,
    *,
    ticket_id: str,
    operator_id: str,
    target_user_id: str,
    target_upn: str,
    policy_tier: ResetTier,
    checks_required: tuple[VerificationMethod, ...],
    checks_completed: tuple[VerificationMethod, ...],
    directory_contact_confirmed: bool,
    verified_id_presentation_ref: str | None = None,
    manager_callback_ref: str | None = None,
    peer_admin_callback_ref: str | None = None,
    step_up_ref: str | None = None,
    outcome: VerificationOutcome,
    denial_reason: str | None = None,
    timestamp_utc: datetime | None = None,
) -> ResetVerificationRecord:
    """Append a hash-chained ResetVerificationRecord under an exclusive file lock."""
    if not audit_log.is_file():
        raise LedgerNotInitialisedError(
            f"Audit ledger '{audit_log}' does not exist. "
            f"Run 'entra-ai-audit reset-guard init --audit-log {audit_log}' first."
        )
    ts = _normalise_timestamp(timestamp_utc)
    with _locked_ledger_file(audit_log) as handle:
        next_sequence, prev_hash = _read_tail_state(handle, audit_log)
        record = _build_record(
            sequence=next_sequence,
            prev_hash=prev_hash,
            timestamp_utc=ts,
            ticket_id=ticket_id,
            operator_id=operator_id,
            target_user_id=target_user_id,
            target_upn=target_upn,
            policy_tier=policy_tier,
            checks_required=checks_required,
            checks_completed=checks_completed,
            directory_contact_confirmed=directory_contact_confirmed,
            verified_id_presentation_ref=verified_id_presentation_ref,
            manager_callback_ref=manager_callback_ref,
            peer_admin_callback_ref=peer_admin_callback_ref,
            step_up_ref=step_up_ref,
            outcome=outcome,
            denial_reason=denial_reason,
        )
        handle.seek(0, os.SEEK_END)
        handle.write(f"{serialise_record(record)}\n")
    return record
