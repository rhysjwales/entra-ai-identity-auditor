"""Integrity verification for the reset-audit.jsonl SHA-256 hash chain."""

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from pydantic import ValidationError

from entra_ai_audit.models.reset_guard import ResetVerificationRecord
from entra_ai_audit.reset_guard.ledger import GENESIS_PREV_HASH, compute_entry_hash


@dataclass(frozen=True)
class LedgerVerificationIssue:
    """Pinpoint failure detected during audit-verify."""

    line_number: int
    reason: str


@dataclass(frozen=True)
class LedgerVerificationResult:
    """Outcome of verifying a reset-audit.jsonl hash-chained ledger."""

    is_valid: bool
    records_checked: int
    first_sequence: int | None
    last_sequence: int | None
    latest_hash: str | None
    issues: tuple[LedgerVerificationIssue, ...]
    warnings: tuple[str, ...]


def verify_ledger(audit_log: Path) -> LedgerVerificationResult:
    """Verify schema, sequence monotonicity, prev_hash linkage, and SHA-256 hashes.

    Reads every line of ``audit_log`` and reports exact 1-based line numbers for
    any blank line, corrupt JSON, schema violation, sequence gap/reordering,
    broken ``prev_hash`` link, or recomputed ``entry_hash`` mismatch.
    """
    raw_text = audit_log.read_text(encoding="utf-8")
    if not raw_text:
        return LedgerVerificationResult(
            is_valid=False,
            records_checked=0,
            first_sequence=None,
            last_sequence=None,
            latest_hash=None,
            issues=(
                LedgerVerificationIssue(
                    line_number=1,
                    reason="Audit ledger is empty; expected genesis record starting at sequence 1.",
                ),
            ),
            warnings=(),
        )

    # Preserve blank lines (including a trailing blank line caused by extra '\n')
    raw_lines = raw_text.split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines.pop()

    if not raw_lines:
        return LedgerVerificationResult(
            is_valid=False,
            records_checked=0,
            first_sequence=None,
            last_sequence=None,
            latest_hash=None,
            issues=(
                LedgerVerificationIssue(
                    line_number=1,
                    reason="Audit ledger contains no records.",
                ),
            ),
            warnings=(),
        )

    expected_sequence = 1
    expected_prev_hash = GENESIS_PREV_HASH
    previous_ts: datetime | None = None
    first_sequence: int | None = None
    last_sequence: int | None = None
    latest_hash: str | None = None
    records_checked = 0
    issues: list[LedgerVerificationIssue] = []
    warnings: list[str] = []

    for line_no, raw_line in enumerate(raw_lines, start=1):
        if not raw_line.strip():
            issues.append(
                LedgerVerificationIssue(
                    line_number=line_no,
                    reason="Blank or whitespace-only line detected in audit ledger.",
                )
            )
            break

        try:
            parsed = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            issues.append(
                LedgerVerificationIssue(
                    line_number=line_no,
                    reason=f"Malformed JSON: {exc.msg}.",
                )
            )
            break

        if not isinstance(parsed, dict):
            issues.append(
                LedgerVerificationIssue(
                    line_number=line_no,
                    reason="Ledger line must be a JSON object.",
                )
            )
            break

        try:
            record = ResetVerificationRecord.model_validate(parsed)
        except ValidationError as exc:
            first_err = exc.errors()[0]
            loc = ".".join(str(part) for part in first_err.get("loc", ()))
            msg = first_err.get("msg", "Schema validation error")
            issues.append(
                LedgerVerificationIssue(
                    line_number=line_no,
                    reason=f"Schema validation failed at '{loc}': {msg}.",
                )
            )
            break

        if record.sequence != expected_sequence:
            issues.append(
                LedgerVerificationIssue(
                    line_number=line_no,
                    reason=(
                        f"Sequence monotonicity violated: expected sequence {expected_sequence}, "
                        f"found {record.sequence}."
                    ),
                )
            )
            break

        if record.prev_hash != expected_prev_hash:
            issues.append(
                LedgerVerificationIssue(
                    line_number=line_no,
                    reason=(
                        f"Broken prev_hash linkage: expected {expected_prev_hash}, "
                        f"found {record.prev_hash}."
                    ),
                )
            )
            break

        recomputed_hash = compute_entry_hash(record)
        if record.entry_hash != recomputed_hash:
            issues.append(
                LedgerVerificationIssue(
                    line_number=line_no,
                    reason=(
                        f"Entry SHA-256 hash mismatch: expected {recomputed_hash}, "
                        f"found {record.entry_hash}."
                    ),
                )
            )
            break

        if previous_ts is not None and record.timestamp_utc < previous_ts:
            warnings.append(
                f"Line {line_no}: timestamp_utc ({record.timestamp_utc.strftime('%Y-%m-%dT%H:%M:%SZ')}) "
                f"is earlier than previous record ({previous_ts.strftime('%Y-%m-%dT%H:%M:%SZ')})."
            )

        if first_sequence is None:
            first_sequence = record.sequence
        last_sequence = record.sequence
        latest_hash = record.entry_hash
        previous_ts = record.timestamp_utc
        expected_prev_hash = record.entry_hash
        expected_sequence += 1
        records_checked += 1

    return LedgerVerificationResult(
        is_valid=len(issues) == 0,
        records_checked=records_checked,
        first_sequence=first_sequence,
        last_sequence=last_sequence,
        latest_hash=latest_hash,
        issues=tuple(issues),
        warnings=tuple(warnings),
    )
