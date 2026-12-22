# Entra AI Identity Threat Auditor (`entra-ai-audit`)

An offline-first, deterministic Microsoft Entra ID security auditor with **v2.0 modular hygiene packs** covering AI agents and non-human identities (`nhi`), AD and Entra security groups (`groups`), Privileged Identity Management (`pim`), and Conditional Access and authentication hygiene (`ca`). Includes a Stage 2 deepfake-resistant Helpdesk Reset Guard with a SHA-256 hash-chained ledger, a Stage 3 dry-run PowerShell 7 remediation script generator, and optional strictly read-only Microsoft Graph ingestion.

- **Portfolio & Author**: [https://rhysj.wales](https://rhysj.wales) | [https://github.com/rhysjwales](https://github.com/rhysjwales)
- **Live showcase**: [https://rhysj.wales/tools/entra-auditor/](https://rhysj.wales/tools/entra-auditor/)
- **Licence**: MIT (Copyright 2026 Rhys Jones)
- **Runtime**: Python 3.12+ (with generated PowerShell 7.2+ / `Microsoft.Graph` remediation scripts)

## Privacy & Security Architecture

- **Offline by default**: Running `entra-ai-audit --demo`, `entra-ai-audit scan --demo`, or `entra-ai-audit scan --input <path>` makes zero network connections and transmits zero telemetry. All identity graph analysis, scoring, and evidence rendering execute locally.
- **Read-only live ingestion (`[graph]` extra)**: Optional Microsoft Graph mode requests strictly read-only permissions and aborts with exit code `4` under `--strict-readonly` if unapproved or write scopes appear on the token.
- **Dry-run remediation by default**: Every generated PowerShell 7 remediation script defaults to `-WhatIf` (`$WhatIfPreference = $true`), enforces a `Get-MgContext` tenant ID guardrail, requires an explicit `-Execute` switch, refuses Graph mutation on AD-synced groups, creates Conditional Access policies strictly in report-only mode with break-glass exclusions, and preserves at least 2 Global Administrators on PIM scripts.
- **Strict-CSP, zero-JavaScript HTML reports**: Every generated `report.html` and `diff.html` is a single self-contained file enforcing `default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:;` with pure-Python topological inline SVG blast-radius graphs and CSS-only severity filters.
- **Public-safe synthetic demo data**: The bundled `--demo` tenant (`Severn Valley Logistics Ltd`) uses RFC 2606 `.example` domains and deterministic placeholder GUIDs. Existing v1 offline snapshots remain backwards-compatible.

## Quickstart

Install in editable or standard mode inside a Python 3.12+ virtual environment:

```bash
# Core offline CLI + development tools
pip install -e ".[dev]"

# Optional: include read-only Microsoft Graph ingestion (httpx + msal)
pip install -e ".[dev,graph]"
```

Run the bundled offline demonstration tenant (`Severn Valley Logistics Ltd`, evaluated as of `2026-06-15T00:00:00Z`) across all four hygiene packs:

```bash
entra-ai-audit scan --demo --packs all --out ./demo-output
```

This writes `report.html`, `report.md`, and `findings.json` to `./demo-output` in under two seconds.

## CLI Usage

### Modular Hygiene Packs (`--packs`)

All audit, diff, and remediation commands accept `--packs` with a comma-separated list of `nhi`, `groups`, `pim`, `ca`, or `all` (default: `all`):

```bash
# Run all four modular hygiene packs against the bundled synthetic demo tenant
entra-ai-audit scan --demo --packs all --out ./demo-output --format html,md,json,csv

# Run strictly the NHI pack (produces the exact v1-compatible NHI risk score)
entra-ai-audit scan --demo --packs nhi --out ./demo-nhi-only --format html,md,json

# Run selected packs against an offline tenant snapshot directory or JSON file
entra-ai-audit scan --input ./fixtures/demo_tenant --packs groups,pim,ca --out ./audit-output --fail-on high

# Override evaluation timestamp deterministically
entra-ai-audit scan --input ./fixtures/demo_tenant --packs all --out ./audit-output --as-of 2026-06-15T00:00:00Z
```

When `csv` is included in `--format`, `findings.csv` is written in UTF-8 with spreadsheet formula neutralisation, deterministic ordering, and columns: `finding_id, rule_id, severity, title, subject_name, subject_type, owasp_agentic, nist_nccoe, cyber_essentials, remediation_id`. Any licence-gated or telemetry-unavailable rules appear explicitly as `NOT_EVALUATED` rather than silent passes.

### Before-and-After Remediation Diff Mode (`diff`)

Compare a baseline `findings.json` against a post-remediation `findings.json` over the intersection of packs evaluated in both snapshots, displaying both overall and per-pack before/after scorecards:

```bash
# Offline before-and-after demo comparing Severn Valley Logistics Ltd across all packs
entra-ai-audit diff --demo --packs all --out ./diff-output --format html,md,json,csv

# Compare two findings.json files restricted to PIM and Conditional Access packs
entra-ai-audit diff \
  --baseline ./before/findings.json \
  --current ./after/findings.json \
  --packs pim,ca \
  --out ./diff-output \
  --format html,md,json \
  --fail-on-new high
```

Diff outputs written to `--out`:

- `diff.html`: Self-contained, zero-JavaScript, strict-CSP HTML diff report with side-by-side inline SVG risk gauges, score delta banner, per-pack before/after comparison table, severity/category comparison tables, and sections for newly introduced, remediated, and persistent findings.
- `diff.md`: Markdown posture delta summary with per-pack before/after table ready for pull requests and change-advisory tickets.
- `diff.json`: Canonical JSON delta manifest for CI pipelines and dashboards.
- `diff.csv` (optional, when `csv` is passed in `--format`): UTF-8 CSV listing every changed and persistent finding with a leading `diff_status` column (`NEW`, `REMEDIATED`, `PERSISTENT`).

### Stage 2: Deepfake-Resistant Helpdesk Reset Guard (`reset-guard`)

```bash
# Initialise default UK SME policy tiers (reset-policy.json) and genesis ledger entry
entra-ai-audit reset-guard init --audit-log ./reset-audit.jsonl

# Non-interactive privileged verification (requires Entra Verified ID, callback, FIDO2 step-up, directory confirmation)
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

# Verify SHA-256 hash chain integrity across every line of the ledger
entra-ai-audit reset-guard audit-verify --audit-log ./reset-audit.jsonl
```

See [docs/reset-guard-runbook.md](docs/reset-guard-runbook.md) for the full helpdesk SOP, interactive workflow, and hash-chain threat model.

### Stage 3: Dry-Run Remediation Script Generator (`remediate`) & Live Read-Only Graph Mode (`scan --graph`)

```bash
# Generate per-finding PowerShell 7 (-WhatIf default) scripts for all packs
entra-ai-audit remediate \
  --findings ./demo-output/findings.json \
  --packs all \
  --out ./demo-output/remediation \
  --dry-run

# Filter remediation script generation to specific packs or a single rule
entra-ai-audit remediate \
  --findings ./demo-output/findings.json \
  --packs groups,pim \
  --out ./demo-output/remediation-groups-pim

# Optional read-only Microsoft Graph collection + local snapshot export (requires [graph] extra)
entra-ai-audit scan \
  --graph \
  --tenant-id 11111111-2222-4333-8444-555555555555 \
  --auth-mode device-code \
  --snapshot-out ./snapshots/live \
  --out ./audit-output/live
```

See [docs/graph-permissions.md](docs/graph-permissions.md) for least-privilege Entra ID app registration instructions and read-only token guardrails.

### Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Success: scan passed `--fail-on`, `reset-guard verify` approved, `audit-verify` valid, or `remediate` succeeded. |
| `1` | Input, invalid `--packs` / `--format`, schema validation, existing-ledger protection, or operational error. |
| `2` | Policy breach: findings met/exceeded `--fail-on` or `--fail-on-new` threshold, OR `reset-guard verify` returned `DENIED`. |
| `3` | Audit ledger integrity failure: `reset-guard audit-verify` detected tampering, broken linkage, or corrupt lines. |
| `4` | Graph auth/guardrail error: missing `[graph]` extra, MSAL authentication failure, or write scopes present under `--strict-readonly`. |

## Modular Hygiene Packs & Detection Rules (22 Rules)

### Pack 1: AI & Non-Human Identities (`nhi`, weight `35%`, `NHI-001` to `NHI-012`)

| Rule ID | Title | Severity | Risk Category | Remediation |
| --- | --- | --- | --- | --- |
| `NHI-001` | Transitive / Inherited High-Privilege Escalation Chain | `CRITICAL` | Agent & Delegation Escalation | `REM-001` |
| `NHI-002` | Unverified Publisher with Tenant-Wide Sensitive OAuth Consent | `CRITICAL` | Privilege & OAuth Consent | `REM-002` |
| `NHI-003` | Direct Over-Privileged Application Permission on NHI | `CRITICAL` | Privilege & OAuth Consent | `REM-003` |
| `NHI-004` | Orphaned High-Privilege Non-Human Identity | `HIGH` | Lifecycle & Ownership | `REM-004` |
| `NHI-005` | Autonomous AI Agent Without Human Sponsor or Owner | `HIGH` | Agent & Delegation Escalation | `REM-005` |
| `NHI-006` | Multi-Hop Agent Blueprint Delegation Sprawl | `HIGH` | Agent & Delegation Escalation | `REM-006` |
| `NHI-007` | Managed Identity with Excessive Entra / Graph Privileges | `HIGH` | Privilege & OAuth Consent | `REM-007` |
| `NHI-008` | Long-Lived Active Client Secret or Certificate | `MEDIUM` | Credential Hygiene | `REM-008` |
| `NHI-009` | Expired Credential Retained on Active NHI | `MEDIUM` | Credential Hygiene | `REM-009` |
| `NHI-010` | Stale / Inactive NHI with Active Credentials & Permissions | `MEDIUM` | Lifecycle & Ownership | `REM-010` |
| `NHI-011` | Multi-Tenant Unverified Application with Sensitive Scopes | `MEDIUM` | Privilege & OAuth Consent | `REM-011` |
| `NHI-012` | Active Credential Expiring Within 30 Days | `LOW` | Credential Hygiene | `REM-012` |

### Pack 2: AD & Entra Groups (`groups`, weight `15%`, `GRP-001` to `GRP-004`)

| Rule ID | Title | Severity | Risk Category | Remediation |
| --- | --- | --- | --- | --- |
| `GRP-001` | Nested Group Privilege Escalation (2+ hops via bounded cycle-safe BFS) | `CRITICAL` | Groups & Hybrid Governance | `REM-GRP-001` |
| `GRP-002` | Hybrid On-Premises Synced AD Group Holding Cloud Privileges | `HIGH` | Groups & Hybrid Governance | `REM-GRP-002` |
| `GRP-003` | Ownerless or Stale Privileged Security Group | `MEDIUM` | Groups & Hybrid Governance | `REM-GRP-003` |
| `GRP-004` | Overly Broad or Risky Dynamic Privileged Group Rule | `HIGH` | Groups & Hybrid Governance | `REM-GRP-004` |

### Pack 3: Privileged Identity Management (`pim`, weight `25%`, `PIM-001` to `PIM-003`)

| Rule ID | Title | Severity | Risk Category | Remediation |
| --- | --- | --- | --- | --- |
| `PIM-001` | Standing Permanent Active Privileged Directory Role Assignment | `CRITICAL` | Privileged Access & PIM | `REM-PIM-001` |
| `PIM-002` | Weak PIM Role Activation Policy (Entra ID P2 licence-aware) | `HIGH` | Privileged Access & PIM | `REM-PIM-002` |
| `PIM-003` | Global Administrator Count Out of Bounds (2 to 4) or Break-Glass Hygiene Failure | `CRITICAL` / `HIGH` | Privileged Access & PIM | `REM-PIM-003` |

### Pack 4: Conditional Access & Auth Hygiene (`ca`, weight `25%`, `CA-001` to `CA-003`)

| Rule ID | Title | Severity | Risk Category | Remediation |
| --- | --- | --- | --- | --- |
| `CA-001` | Legacy Authentication Not Blocked or Missing Baseline MFA Policy (Security Defaults aware) | `CRITICAL` | Conditional Access & Auth Hygiene | `REM-CA-001` |
| `CA-002` | Privileged Users Relying on Phishable MFA (SMS / voice) | `HIGH` | Conditional Access & Auth Hygiene | `REM-CA-002` |
| `CA-003` | Missing Workload Identity Conditional Access (licence-aware) or Overbroad Policy Exclusions | `HIGH` | Conditional Access & Auth Hygiene | `REM-CA-003` |

## Bounded Per-Pack Scoring (0 to 100)

To prevent score inflation when additional hygiene packs are enabled, each pack computes its own bounded `0 to 100` scorecard (`PackScore`) alongside rule coverage:

- **`nhi` (`0.35`)**: Uses the exact v1 capped category model (`Agent & Delegation Escalation` cap `35`, `Privilege & OAuth Consent` cap `30`, `Lifecycle & Ownership` cap `20`, `Credential Hygiene` cap `15`; weights `CRITICAL = 18`, `HIGH = 10`, `MEDIUM = 4`, `LOW = 1`). Preserved in JSON as `risk_summary.v1_nhi_score`.
- **`groups` (`0.15`), `pim` (`0.25`), `ca` (`0.25`)**: Each rule applies logarithmic diminishing returns with a per-rule cap (`CRITICAL` base `30` / cap `45`, `HIGH` base `22` / cap `35`, `MEDIUM` base `12` / cap `22`, `LOW` base `5` / cap `10`), summed and bounded to `0 to 100` per pack.
- **Composite Tenant Risk Score**: Weighted average of evaluated packs normalised by the sum of their weights. Packs with zero evaluated rules are excluded from the average, and running `--packs nhi` produces the exact v1 NHI score.
- **Diff comparison**: `diff` compares both overall and per-pack scores strictly over the packs evaluated in both baseline and current snapshots.

Grade bands: `0 to 15` (`A`), `16 to 35` (`B`), `36 to 60` (`C`), `61 to 80` (`D`), `81 to 100` (`F`).

## Governance & Standards Mapping

All 22 rule mappings live in `src/entra_ai_audit/mappings.py` and align with published 2025-2026 guidance:

1. **OWASP Top 10 for Agentic Applications for 2026** (published 9 December 2025, [genai.owasp.org](https://genai.owasp.org)): Maps findings to published IDs `ASI01` to `ASI10`.
2. **NIST NCCoE "Software and AI Agent Identity and Authorization"** (Concept Paper February 2026, Summary of Comments September 2026, [nccoe.nist.gov](https://www.nccoe.nist.gov)): Maps findings strictly to the four thematic capability areas citing `NIST NCCoE AI Agent Identity Concept Paper (Feb 2026)` without numbered practice-guide control IDs.
3. **UK Cyber Essentials** (NCSC Requirements for IT Infrastructure v3.3 and IASME Danzell question set, effective 27 April 2026, [ncsc.gov.uk](https://www.ncsc.gov.uk)): Maps NHI, group, PIM, and Conditional Access controls (including `CA-002` phishing-resistant MFA for privileged accounts) to the five published technical controls, primarily `User access control` and `Secure configuration`.

## Live Demo Showcase

The live showcase is published at [https://rhysj.wales/tools/entra-auditor/](https://rhysj.wales/tools/entra-auditor/). It runs in the browser against synthetic sample data and includes the v2.0 offline artefacts for the same `Severn Valley Logistics Ltd` tenant.

The repository also includes a static, zero-upload demo showcase generator (`scripts/build_demo_site.py`) that runs the real audit, diff, remediation, and reset-guard engines against the bundled synthetic fixtures. Every generated HTML page enforces a strict Content Security Policy with zero JavaScript and zero external assets.

Build and preview `site/` locally:

```bash
pip install .
python scripts/build_demo_site.py --out site
python -m http.server --directory site 8000
```

Then open `http://localhost:8000` in your browser. The generated `site/` directory is ignored by Git.

## Documentation

- [Helpdesk Reset Guard Runbook](docs/reset-guard-runbook.md)
- [Read-Only Microsoft Graph Permissions Guide](docs/graph-permissions.md)
- [Security Policy](SECURITY.md)
- [Implementation Plan & Engineering Specification](IMPLEMENTATION_PLAN.md)

## Development & Verification

```bash
ruff check .
ruff format --check .
mypy src tests
pytest
```
