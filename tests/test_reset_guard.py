"""Unit and integration tests for Stage 2 Deepfake-Resistant Helpdesk Reset Guard."""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from entra_ai_audit.cli import app
from entra_ai_audit.models.enums import (
    ResetTier,
    VerificationMethod,
    VerificationOutcome,
)
from entra_ai_audit.models.reset_guard import ResetVerificationRecord
from entra_ai_audit.reset_guard.ledger import (
    GENESIS_PREV_HASH,
    LedgerExistsError,
    LedgerNotInitialisedError,
    append_verification_record,
    canonical_payload_bytes,
    compute_entry_hash,
    init_ledger,
)
from entra_ai_audit.reset_guard.policy import (
    default_reset_policy,
    evaluate_reset_policy,
)
from entra_ai_audit.reset_guard.verifier import verify_ledger

runner = CliRunner()


def test_init_creates_policy_and_genesis_and_refuses_overwrite(tmp_path: Path) -> None:
    log_path = tmp_path / "reset-audit.jsonl"
    policy_path = tmp_path / "reset-policy.json"

    res = runner.invoke(app, ["reset-guard", "init", "--audit-log", str(log_path)])
    assert res.exit_code == 0, res.output
    assert log_path.is_file()
    assert policy_path.is_file()

    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    genesis = ResetVerificationRecord.model_validate(json.loads(lines[0]))
    assert genesis.sequence == 1
    assert genesis.prev_hash == GENESIS_PREV_HASH
    assert genesis.entry_hash == compute_entry_hash(genesis)

    # Refuses to overwrite existing non-empty ledger (also tests --log alias)
    res_dup = runner.invoke(app, ["reset-guard", "init", "--log", str(log_path)])
    assert res_dup.exit_code == 1
    assert len(log_path.read_text(encoding="utf-8").splitlines()) == 1

    with pytest.raises(LedgerExistsError):
        init_ledger(log_path)


def test_standard_tier_policy_enforcement() -> None:
    policy = default_reset_policy()

    # Pass: Verified ID + manager callback + directory confirmation
    ok_vid = evaluate_reset_policy(
        policy,
        ResetTier.STANDARD,
        checks_completed=(
            VerificationMethod.ENTRA_VERIFIED_ID,
            VerificationMethod.MANAGER_CALLBACK,
        ),
        directory_contact_confirmed=True,
    )
    assert ok_vid.outcome == VerificationOutcome.APPROVED
    assert ok_vid.denial_reason is None

    # Pass: Out-of-band token + manager callback + directory confirmation
    ok_oob = evaluate_reset_policy(
        policy,
        ResetTier.STANDARD,
        checks_completed=(
            VerificationMethod.OUT_OF_BAND_TOKEN,
            VerificationMethod.MANAGER_CALLBACK,
        ),
        directory_contact_confirmed=True,
    )
    assert ok_oob.outcome == VerificationOutcome.APPROVED

    # Fail: Missing directory contact confirmation
    no_dir = evaluate_reset_policy(
        policy,
        ResetTier.STANDARD,
        checks_completed=(
            VerificationMethod.ENTRA_VERIFIED_ID,
            VerificationMethod.MANAGER_CALLBACK,
        ),
        directory_contact_confirmed=False,
    )
    assert no_dir.outcome == VerificationOutcome.DENIED
    assert no_dir.denial_reason is not None
    assert "Directory contact confirmation" in no_dir.denial_reason

    # Fail: Only 1 check completed
    one_check = evaluate_reset_policy(
        policy,
        ResetTier.STANDARD,
        checks_completed=(VerificationMethod.MANAGER_CALLBACK,),
        directory_contact_confirmed=True,
    )
    assert one_check.outcome == VerificationOutcome.DENIED
    assert one_check.denial_reason is not None

    # Fail: Missing manager callback even with 2 other checks
    no_mgr = evaluate_reset_policy(
        policy,
        ResetTier.STANDARD,
        checks_completed=(
            VerificationMethod.ENTRA_VERIFIED_ID,
            VerificationMethod.OUT_OF_BAND_TOKEN,
        ),
        directory_contact_confirmed=True,
    )
    assert no_mgr.outcome == VerificationOutcome.DENIED
    assert no_mgr.denial_reason is not None
    assert "manager_callback" in no_mgr.denial_reason


def test_privileged_tier_policy_enforcement() -> None:
    policy = default_reset_policy()

    # Pass: All 3 checks (Verified ID, peer-admin/manager callback, FIDO2) + directory confirmed
    ok_priv = evaluate_reset_policy(
        policy,
        ResetTier.PRIVILEGED,
        checks_completed=(
            VerificationMethod.ENTRA_VERIFIED_ID,
            VerificationMethod.MANAGER_CALLBACK,
            VerificationMethod.FIDO2_STEP_UP,
        ),
        directory_contact_confirmed=True,
    )
    assert ok_priv.outcome == VerificationOutcome.APPROVED

    # Fail: Missing FIDO2 step-up (only out-of-band token provided)
    no_fido2 = evaluate_reset_policy(
        policy,
        ResetTier.PRIVILEGED,
        checks_completed=(
            VerificationMethod.ENTRA_VERIFIED_ID,
            VerificationMethod.PEER_ADMIN_CALLBACK,
            VerificationMethod.OUT_OF_BAND_TOKEN,
        ),
        directory_contact_confirmed=True,
    )
    assert no_fido2.outcome == VerificationOutcome.DENIED
    assert no_fido2.denial_reason is not None
    assert "fido2_step_up" in no_fido2.denial_reason

    # Fail: Missing directory contact confirmation
    no_dir = evaluate_reset_policy(
        policy,
        ResetTier.PRIVILEGED,
        checks_completed=(
            VerificationMethod.ENTRA_VERIFIED_ID,
            VerificationMethod.PEER_ADMIN_CALLBACK,
            VerificationMethod.FIDO2_STEP_UP,
        ),
        directory_contact_confirmed=False,
    )
    assert no_dir.outcome == VerificationOutcome.DENIED


def test_cli_verify_approved_and_denied_both_logged_and_chain_valid(tmp_path: Path) -> None:
    log_path = tmp_path / "reset-audit.jsonl"

    assert runner.invoke(app, ["reset-guard", "init", "--audit-log", str(log_path)]).exit_code == 0

    # 1. Approved privileged reset -> exit 0
    res_ok = runner.invoke(
        app,
        [
            "reset-guard",
            "verify",
            "--audit-log",
            str(log_path),
            "--user",
            "admin.ops@severnvalleylogistics.example",
            "--tier",
            "privileged",
            "--operator",
            "helpdesk.op01",
            "--ticket",
            "INC-2026-0412",
            "--verified-id-ref",
            "vid-pres-9f3a2c11",
            "--manager-callback-ref",
            "cb-secadmin-20260615",
            "--step-up-method",
            "fido2_step_up",
            "--step-up-ref",
            "fido2-assert-7741",
            "--directory-contact-confirmed",
        ],
    )
    assert res_ok.exit_code == 0, res_ok.output
    assert "APPROVED" in res_ok.output

    # 2. Denied privileged reset (weak SMS step-up + missing directory contact confirmation) -> exit 2
    res_denied = runner.invoke(
        app,
        [
            "reset-guard",
            "verify",
            "--audit-log",
            str(log_path),
            "--user",
            "admin.security@severnvalleylogistics.example",
            "--tier",
            "privileged",
            "--operator",
            "helpdesk.op02",
            "--ticket",
            "INC-2026-0413",
            "--verified-id-ref",
            "vid-pres-bad",
            "--manager-callback-ref",
            "cb-unverified",
            "--step-up-method",
            "sms",
            "--step-up-ref",
            "sms-123456",
            "--no-directory-contact-confirmed",
        ],
    )
    assert res_denied.exit_code == 2, res_denied.output
    assert "DENIED" in res_denied.output

    # 3. Approved standard reset using --out-of-band-ref -> exit 0
    res_std = runner.invoke(
        app,
        [
            "reset-guard",
            "verify",
            "--log",
            str(log_path),
            "--user",
            "analyst.ops@severnvalleylogistics.example",
            "--tier",
            "standard",
            "--operator",
            "helpdesk.op01",
            "--ticket",
            "INC-2026-0414",
            "--out-of-band-ref",
            "oob-token-9988",
            "--manager-callback-ref",
            "cb-finmgr-20260615",
            "--directory-contact-confirmed",
        ],
    )
    assert res_std.exit_code == 0, res_std.output

    # Verify all 4 records (genesis + 3 attempts) exist and validate cleanly
    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4
    records = [ResetVerificationRecord.model_validate(json.loads(line)) for line in lines]
    assert [r.sequence for r in records] == [1, 2, 3, 4]
    assert records[1].outcome == VerificationOutcome.APPROVED
    assert records[2].outcome == VerificationOutcome.DENIED
    assert records[2].denial_reason is not None
    assert records[3].outcome == VerificationOutcome.APPROVED

    res_verify = runner.invoke(app, ["reset-guard", "audit-verify", "--audit-log", str(log_path)])
    assert res_verify.exit_code == 0, res_verify.output
    assert "VALID" in res_verify.output


def test_canonical_sha256_determinism() -> None:
    ts = datetime(2026, 6, 15, 9, 30, 0, tzinfo=UTC)
    payload_a: dict[str, Any] = {
        "schema_version": "1.0.0",
        "sequence": 1,
        "timestamp_utc": ts,
        "ticket_id": "INC-2026-0001",
        "operator_id": "op.one",
        "target_user_id": "10000000-0000-4000-8000-000000000004",
        "target_upn": "analyst.ops@severnvalleylogistics.example",
        "policy_tier": "standard",
        "checks_required": ["manager_callback", "entra_verified_id"],
        "checks_completed": ["manager_callback", "entra_verified_id"],
        "directory_contact_confirmed": True,
        "verified_id_presentation_ref": "vid-001",
        "manager_callback_ref": "cb-001",
        "step_up_ref": None,
        "outcome": "APPROVED",
        "denial_reason": None,
        "prev_hash": GENESIS_PREV_HASH,
    }
    # Same data with reversed key insertion order and string timestamp
    payload_b = dict(reversed(list(payload_a.items())))
    payload_b["timestamp_utc"] = "2026-06-15T09:30:00+00:00"
    payload_b["entry_hash"] = "f" * 64  # Must be excluded from canonical hash input

    bytes_a = canonical_payload_bytes(payload_a)
    bytes_b = canonical_payload_bytes(payload_b)
    assert bytes_a == bytes_b
    assert b'"entry_hash"' not in bytes_a
    assert b'"timestamp_utc":"2026-06-15T09:30:00Z"' in bytes_a
    assert compute_entry_hash(payload_a) == hashlib.sha256(bytes_a).hexdigest()
    assert compute_entry_hash(payload_a) == compute_entry_hash(payload_b)


def _create_four_record_ledger(tmp_path: Path) -> Path:
    log_path = tmp_path / "chain.jsonl"
    init_ledger(log_path, timestamp_utc=datetime(2026, 6, 15, 8, 0, 0, tzinfo=UTC))
    for i in range(1, 4):
        append_verification_record(
            log_path,
            ticket_id=f"INC-2026-000{i}",
            operator_id="helpdesk.op01",
            target_user_id="10000000-0000-4000-8000-000000000004",
            target_upn="analyst.ops@severnvalleylogistics.example",
            policy_tier=ResetTier.STANDARD,
            checks_required=(
                VerificationMethod.MANAGER_CALLBACK,
                VerificationMethod.ENTRA_VERIFIED_ID,
            ),
            checks_completed=(
                VerificationMethod.MANAGER_CALLBACK,
                VerificationMethod.ENTRA_VERIFIED_ID,
            ),
            directory_contact_confirmed=True,
            verified_id_presentation_ref=f"vid-{i}",
            manager_callback_ref=f"cb-{i}",
            outcome=VerificationOutcome.APPROVED,
            timestamp_utc=datetime(2026, 6, 15, 8, i, 0, tzinfo=UTC),
        )
    return log_path


def test_audit_verify_detects_modified_field(tmp_path: Path) -> None:
    log_path = _create_four_record_ledger(tmp_path)
    lines = log_path.read_text(encoding="utf-8").splitlines()

    # Tamper line 3 (index 2): alter ticket_id without updating hash
    tampered = json.loads(lines[2])
    tampered["ticket_id"] = "INC-2026-9999"
    lines[2] = json.dumps(tampered, sort_keys=True, separators=(",", ":"))
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = verify_ledger(log_path)
    assert not result.is_valid
    assert result.issues[0].line_number == 3
    assert "hash mismatch" in result.issues[0].reason.lower()

    cli_res = runner.invoke(app, ["reset-guard", "audit-verify", "--audit-log", str(log_path)])
    assert cli_res.exit_code == 3
    assert "Line 3" in cli_res.output


def test_audit_verify_detects_deleted_interior_line(tmp_path: Path) -> None:
    log_path = _create_four_record_ledger(tmp_path)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    # Delete interior line 2 (index 1)
    del lines[1]
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = verify_ledger(log_path)
    assert not result.is_valid
    assert result.issues[0].line_number == 2
    assert "sequence" in result.issues[0].reason.lower()

    cli_res = runner.invoke(app, ["reset-guard", "audit-verify", "--audit-log", str(log_path)])
    assert cli_res.exit_code == 3
    assert "Line 2" in cli_res.output


def test_audit_verify_detects_reordered_lines(tmp_path: Path) -> None:
    log_path = _create_four_record_ledger(tmp_path)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    # Swap line 2 and line 3
    lines[1], lines[2] = lines[2], lines[1]
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = verify_ledger(log_path)
    assert not result.is_valid
    assert result.issues[0].line_number == 2

    cli_res = runner.invoke(app, ["reset-guard", "audit-verify", "--audit-log", str(log_path)])
    assert cli_res.exit_code == 3


def test_audit_verify_detects_blank_and_corrupt_lines(tmp_path: Path) -> None:
    log_path = _create_four_record_ledger(tmp_path)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    lines.insert(2, "")
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    blank_res = verify_ledger(log_path)
    assert not blank_res.is_valid
    assert blank_res.issues[0].line_number == 3
    assert "blank" in blank_res.issues[0].reason.lower()

    # Corrupt JSON line
    lines[2] = "{not-json"
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    corrupt_res = verify_ledger(log_path)
    assert not corrupt_res.is_valid
    assert corrupt_res.issues[0].line_number == 3
    assert "malformed json" in corrupt_res.issues[0].reason.lower()


def test_cli_verify_interactive_tty_guided_prompts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    log_path = tmp_path / "interactive.jsonl"
    init_ledger(log_path)

    # Simulate an interactive terminal session
    monkeypatch.setattr("entra_ai_audit.cli._stdin_is_tty", lambda: True)
    answers = (
        "\n".join(
            [
                "analyst.ops@severnvalleylogistics.example",  # user
                "standard",  # tier
                "INC-2026-0999",  # ticket
                "helpdesk.interactive",  # operator
                "y",  # directory contact confirmed
                "vid-interactive-01",  # verified id ref
                "cb-manager-01",  # manager callback ref
            ]
        )
        + "\n"
    )

    res = runner.invoke(
        app,
        ["reset-guard", "verify", "--audit-log", str(log_path)],
        input=answers,
    )
    assert res.exit_code == 0, res.output
    assert "APPROVED" in res.output
    assert verify_ledger(log_path).is_valid


def test_cli_verify_standard_denial_preserves_bracketed_options(tmp_path: Path) -> None:
    log_path = tmp_path / "reset-audit.jsonl"
    assert runner.invoke(app, ["reset-guard", "init", "--audit-log", str(log_path)]).exit_code == 0

    # Standard-tier denial with only manager callback: missing [entra_verified_id or out_of_band_token]
    res = runner.invoke(
        app,
        [
            "reset-guard",
            "verify",
            "--audit-log",
            str(log_path),
            "--user",
            "analyst.ops@severnvalleylogistics.example",
            "--tier",
            "standard",
            "--operator",
            "helpdesk.op01",
            "--ticket",
            "INC-2026-0415",
            "--manager-callback-ref",
            "cb-finmgr-20260615",
            "--directory-contact-confirmed",
        ],
    )
    assert res.exit_code == 2, res.output
    assert "DENIED" in res.output
    assert "[entra_verified_id or out_of_band_token]" in res.output
    assert verify_ledger(log_path).is_valid


def test_cli_verify_fails_cleanly_without_prior_init(tmp_path: Path) -> None:
    missing_log = tmp_path / "uninitialised" / "reset-audit.jsonl"

    res = runner.invoke(
        app,
        [
            "reset-guard",
            "verify",
            "--audit-log",
            str(missing_log),
            "--user",
            "analyst.ops@severnvalleylogistics.example",
            "--tier",
            "standard",
            "--operator",
            "helpdesk.op01",
            "--ticket",
            "INC-2026-0416",
            "--verified-id-ref",
            "vid-01",
            "--manager-callback-ref",
            "cb-01",
            "--directory-contact-confirmed",
        ],
    )
    assert res.exit_code == 1, res.output
    assert "reset-guard init" in res.output
    assert not missing_log.exists()

    # Empty 0-byte file without genesis entry must also fail cleanly
    empty_log = tmp_path / "empty-audit.jsonl"
    empty_log.write_text("", encoding="utf-8")
    res_empty = runner.invoke(
        app,
        [
            "reset-guard",
            "verify",
            "--audit-log",
            str(empty_log),
            "--user",
            "analyst.ops@severnvalleylogistics.example",
            "--tier",
            "standard",
            "--operator",
            "helpdesk.op01",
            "--ticket",
            "INC-2026-0417",
            "--verified-id-ref",
            "vid-01",
            "--manager-callback-ref",
            "cb-01",
            "--directory-contact-confirmed",
        ],
    )
    assert res_empty.exit_code == 1, res_empty.output
    assert "reset-guard init" in res_empty.output
    assert empty_log.read_text(encoding="utf-8") == ""

    # Library-level enforcement prevents appending without init
    with pytest.raises(LedgerNotInitialisedError):
        append_verification_record(
            missing_log,
            ticket_id="INC-2026-0418",
            operator_id="helpdesk.op01",
            target_user_id="10000000-0000-4000-8000-000000000004",
            target_upn="analyst.ops@severnvalleylogistics.example",
            policy_tier=ResetTier.STANDARD,
            checks_required=(VerificationMethod.MANAGER_CALLBACK,),
            checks_completed=(VerificationMethod.MANAGER_CALLBACK,),
            directory_contact_confirmed=True,
            outcome=VerificationOutcome.APPROVED,
        )
    assert not missing_log.exists()


def test_cli_verify_fails_closed_when_step_up_ref_lacks_step_up_method(tmp_path: Path) -> None:
    log_path = tmp_path / "fail-closed.jsonl"
    assert runner.invoke(app, ["reset-guard", "init", "--audit-log", str(log_path)]).exit_code == 0

    # Supplying --step-up-ref WITHOUT --step-up-method must fail closed (never credit FIDO2)
    res = runner.invoke(
        app,
        [
            "reset-guard",
            "verify",
            "--audit-log",
            str(log_path),
            "--user",
            "admin.ops@severnvalleylogistics.example",
            "--tier",
            "privileged",
            "--operator",
            "helpdesk.op01",
            "--ticket",
            "INC-2026-0500",
            "--verified-id-ref",
            "vid-pres-001",
            "--manager-callback-ref",
            "cb-mgr-001",
            "--step-up-ref",
            "unclassified-code-1234",
            "--directory-contact-confirmed",
        ],
    )
    assert res.exit_code == 1, res.output
    assert "--step-up-method" in res.output
    assert "APPROVED" not in res.output
    # No bogus approved record written to the ledger
    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert verify_ledger(log_path).is_valid


def test_ledger_preserves_both_callback_refs_and_verifies_legacy_v1_ledgers(
    tmp_path: Path,
) -> None:
    # 1. Construct a legacy v1.2 ledger entry WITHOUT the peer_admin_callback_ref key
    legacy_log = tmp_path / "legacy-v12.jsonl"
    legacy_genesis: dict[str, Any] = {
        "schema_version": "1.0.0",
        "sequence": 1,
        "timestamp_utc": "2026-06-15T08:00:00Z",
        "ticket_id": "GENESIS",
        "operator_id": "system-init",
        "target_user_id": "00000000-0000-4000-8000-000000000000",
        "target_upn": "genesis@ledger.example",
        "policy_tier": "standard",
        "checks_required": [],
        "checks_completed": [],
        "directory_contact_confirmed": True,
        "verified_id_presentation_ref": None,
        "manager_callback_ref": None,
        "step_up_ref": None,
        "outcome": "APPROVED",
        "denial_reason": None,
        "prev_hash": GENESIS_PREV_HASH,
    }
    legacy_genesis["entry_hash"] = compute_entry_hash(legacy_genesis)
    legacy_log.write_text(
        json.dumps(legacy_genesis, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    assert verify_ledger(legacy_log).is_valid

    # 2. Append a v1.3 entry via CLI supplying BOTH --manager-callback-ref and --peer-admin-callback-ref
    res = runner.invoke(
        app,
        [
            "reset-guard",
            "verify",
            "--audit-log",
            str(legacy_log),
            "--user",
            "admin.ops@severnvalleylogistics.example",
            "--tier",
            "privileged",
            "--operator",
            "helpdesk.op01",
            "--ticket",
            "INC-2026-0501",
            "--verified-id-ref",
            "vid-pres-501",
            "--manager-callback-ref",
            "cb-mgr-501",
            "--peer-admin-callback-ref",
            "cb-peer-501",
            "--step-up-method",
            "fido2_step_up",
            "--step-up-ref",
            "fido2-501",
            "--directory-contact-confirmed",
        ],
    )
    assert res.exit_code == 0, res.output

    lines = legacy_log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    rec2 = ResetVerificationRecord.model_validate(json.loads(lines[1]))
    assert rec2.manager_callback_ref == "cb-mgr-501"
    assert rec2.peer_admin_callback_ref == "cb-peer-501"
    assert rec2.entry_hash == compute_entry_hash(rec2)

    # Full chain from legacy genesis through v1.3 dual-callback record verifies cleanly
    result = verify_ledger(legacy_log)
    assert result.is_valid
    assert result.records_checked == 2
