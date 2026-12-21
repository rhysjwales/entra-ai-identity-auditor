# Deepfake-Resistant Helpdesk Reset Guard Runbook

This Standard Operating Procedure (SOP) governs high-risk Microsoft Entra ID account recovery operations (password resets, MFA re-registration, and Temporary Access Pass issuance) using `entra-ai-audit reset-guard`.

## 1. Threat Model: Countering Voice-Clone Social Engineering

Real-time voice cloning requires only a short audio sample from public calls, voicemails, or conference recordings to impersonate an executive or IT administrator over the telephone. Attackers routinely target IT helpdesks to bypass phishing-resistant MFA by persuading an operator to issue a Temporary Access Pass (TAP) or reset MFA methods.

**Non-negotiable operational rule**: Voice recognition and caller-supplied telephone numbers are never accepted as identity verification factors.

## 2. UK SME Verification Policy Tiers (`reset-policy.json`)

Default UK SME tiers are written automatically by `entra-ai-audit reset-guard init` and can be customised in `reset-policy.json`:

| Tier | Scope | Mandatory Checks | Anti-Deepfake Controls |
| --- | --- | --- | --- |
| `standard` | Non-privileged staff and contractors | At least **2** independent out-of-band checks: (`entra_verified_id` **OR** `out_of_band_token`) **AND** independent line-manager callback (`manager_callback`). | Operator must confirm `directory_contact_confirmed = true` (callback number pulled directly from Entra ID or HRIS, never supplied by the caller). |
| `privileged` | Global Admins, Security Admins, Privileged Role Admins, Finance Signatories, AI Agent Blueprint Sponsors | All **3** checks: Entra Verified ID presentation with FaceCheck/liveness (`entra_verified_id`), independent manager or peer-admin callback (`manager_callback` or `peer_admin_callback`), **AND** FIDO2/hardware step-up verification (`fido2_step_up`). | Aligned with **UK Cyber Essentials v3.3 / IASME Danzell** (`User access control` and passwordless FIDO2/security key authentication). Weak step-up methods (SMS, voice, email, or TOTP) are rejected. |

Every attempt, whether `APPROVED` (exit code `0`) or `DENIED` (exit code `2`), is appended to `reset-audit.jsonl` so failed social-engineering attempts remain visible to the Security Operations Centre (SOC).

## 3. Initialising the Ledger and Policy

Run once per helpdesk environment before processing reset requests:

```bash
entra-ai-audit reset-guard init --audit-log ./reset-audit.jsonl
```

This creates:

1. `reset-policy.json` next to the audit log (or at `--policy <path>`) with default UK SME `standard` and `privileged` tiers.
2. `reset-audit.jsonl` containing the sequence `#1` genesis record linked from `prev_hash = "0" * 64`.

`reset-guard init` refuses to overwrite an existing non-empty ledger (exit code `1`) so historical audit entries cannot be destroyed accidentally. Conversely, `reset-guard verify` refuses to append to a missing or uninitialised ledger and instructs the operator to run `reset-guard init` first, preventing silent creation of a genesis-less ledger on a mistyped path or after accidental deletion.

## 4. Executing a Verification Check

### 4.1 Interactive Guided Mode (Service Desk Terminal)

When run from an interactive TTY without all verification flags, `reset-guard verify` guides the operator step by step:

```bash
entra-ai-audit reset-guard verify --audit-log ./reset-audit.jsonl
```

### 4.2 Non-Interactive Mode (Ticketing Integration / CI Testing)

Example approved **standard** tier verification:

```bash
entra-ai-audit reset-guard verify \
  --audit-log ./reset-audit.jsonl \
  --user analyst.ops@severnvalleylogistics.example \
  --tier standard \
  --operator helpdesk.op01 \
  --ticket INC-2026-0411 \
  --verified-id-ref vid-pres-4410a \
  --manager-callback-ref cb-mgr-20260615-0901 \
  --directory-contact-confirmed
```

Example approved **privileged** tier verification (all 3 checks required):

```bash
entra-ai-audit reset-guard verify \
  --audit-log ./reset-audit.jsonl \
  --user admin.ops@severnvalleylogistics.example \
  --tier privileged \
  --operator helpdesk.op01 \
  --ticket INC-2026-0412 \
  --verified-id-ref vid-pres-9f3a2c11 \
  --manager-callback-ref cb-secadmin-20260615-0912 \
  --step-up-method fido2_step_up \
  --step-up-ref fido2-assert-7741 \
  --directory-contact-confirmed
```

If any mandatory check is missing or `--no-directory-contact-confirmed` is supplied, the tool prints `Verification Outcome : DENIED`, records the `denial_reason` in `reset-audit.jsonl`, and exits with code `2`.

## 5. Verifying Audit Ledger Integrity

Run `audit-verify` on a scheduled basis and before any compliance review:

```bash
entra-ai-audit reset-guard audit-verify --audit-log ./reset-audit.jsonl
```

`audit-verify` validates every line of `reset-audit.jsonl`:

1. Rejects blank or malformed JSON lines.
2. Validates every line strictly against the Pydantic v2 `ResetVerificationRecord` schema.
3. Confirms monotonic sequence numbering starting at `1`.
4. Verifies `prev_hash` linkage from genesis (`"0" * 64`) through the latest record.
5. Recomputes the canonical SHA-256 `entry_hash` over all fields excluding `entry_hash` (with `timestamp_utc` formatted as ISO-8601 UTC with `Z`, `sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=False`, UTF-8).

Exit code `0` confirms an intact chain from genesis through the final record present in the file. Exit code `3` pinpoints the exact failing line number and reason. Because tail truncation is undetectable by a pure hash chain alone, also confirm that the reported `(last_sequence, latest_hash)` matches or advances beyond your latest externally anchored checkpoint (see Section 6).

## 6. Hash-Chain Limitations & Practical Mitigations

A pure local SHA-256 hash chain detects in-place field modification, interior line deletion, line insertion, reordering, and blank/corrupt lines. However, **tail truncation of `reset-audit.jsonl` is undetectable by a pure hash chain alone**, and a local hash chain is not sufficient on its own against an attacker who holds local write access to the ledger host:

| Limitation | Attack Scenario | Recommended Mitigation |
| --- | --- | --- |
| **Tail truncation (undetectable locally)** | An adversary with file write access deletes the final `k` lines (for example, erasing their own `DENIED` social-engineering attempt). Because every remaining record still links cleanly from genesis, `audit-verify` exits `0` on the truncated prefix. | Anchor `(sequence, entry_hash)` checkpoints externally on a scheduled or per-event basis (SIEM ingestion, WORM/immutable cloud object storage, or a signed daily checkpoint digest) and reconcile `audit-verify` output against the latest external checkpoint. |
| **Full rewrite from genesis** | An attacker with file overwrite permissions rewrites the entire ledger from `sequence = 1` with recomputed hashes. | Combine external hash checkpointing with OS-level append-only attributes (such as `chattr +a` on dedicated Linux log hosts) and real-time SIEM forwarding. |
| **Unauthenticated operator ID** | A local user passes an arbitrary `--operator` value. | Execute `reset-guard` on a managed jump host or wrapper script that derives `operator_id` from the authenticated OS or Entra ID session and restricts ledger permissions to a dedicated service account. |
| **Concurrent local writes** | Multiple operators writing simultaneously could race on sequence numbers. | `reset-guard` uses exclusive `fcntl.flock` file locking with `flush()` and `os.fsync()` on POSIX hosts; avoid storing the ledger on network shares that do not support advisory locking. |

## 7. Incident Escalation

If `reset-guard verify` outputs `DENIED` due to a caller refusing out-of-band callback or pushing urgency on a privileged account, immediately:

1. Do **not** issue a password reset, MFA reset, or TAP.
2. Preserve the logged `DENIED` record sequence number and `entry_hash` in the incident ticket.
3. Escalate to the Security Operations Centre (SOC) as a suspected social-engineering / voice-clone impersonation attempt.
