# Entra AI Identity Threat Auditor (`entra-ai-audit`)

An offline-first, deterministic Microsoft Entra ID security auditor focused on AI agent blueprints, autonomous agents, service principals, managed identities, and non-human identity (NHI) attack paths. Includes a Stage 2 deepfake-resistant Helpdesk Reset Guard with a SHA-256 hash-chained ledger, a Stage 3 dry-run PowerShell 7 remediation script generator, and optional strictly read-only Microsoft Graph ingestion.

- **Portfolio & Author**: [https://rhysj.wales](https://rhysj.wales) | [https://github.com/rhysjwales](https://github.com/rhysjwales)
- **Licence**: MIT (Copyright 2026 Rhys Jones)
- **Runtime**: Python 3.12+ (with generated PowerShell 7.2+ / `Microsoft.Graph` remediation scripts)

## Privacy & Security Architecture

- **Offline by default**: Running `entra-ai-audit --demo` or `entra-ai-audit scan --input <path>` makes zero network connections and transmits zero telemetry. All identity graph analysis, scoring, and evidence rendering execute locally.
- **Read-only live ingestion (`[graph]` extra)**: Optional Microsoft Graph mode strictly requests only four read-only permissions (`Application.Read.All`, `Directory.Read.All`, `AuditLog.Read.All`, `DelegatedPermissionGrant.Read.All`) and aborts with exit code `4` under `--strict-readonly` if write scopes appear on the token.
- **Dry-run remediation by default**: Every generated PowerShell 7 remediation script defaults to `-WhatIf` (`$WhatIfPreference = $true`), enforces a `Get-MgContext` tenant ID guardrail, and requires an explicit `-Execute` switch.
- **Strict-CSP, zero-JavaScript HTML reports**: Every generated `report.html` is a single self-contained file enforcing `default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:;` with pure-Python inline SVG blast-radius graphs and CSS-only severity filters.
- **Public-safe synthetic demo data**: The bundled `--demo` tenant (`Severn Valley Logistics Ltd`) uses RFC 2606 `.example` domains and deterministic placeholder GUIDs.

## Quickstart

Install in editable or standard mode inside a Python 3.12+ virtual environment:

```bash
# Core offline CLI + development tools
pip install -e ".[dev]"

# Optional: include read-only Microsoft Graph ingestion (httpx + msal)
pip install -e ".[dev,graph]"
```

Run the bundled offline demonstration tenant (`Severn Valley Logistics Ltd`, evaluated as of `2026-06-15T00:00:00Z`):

```bash
entra-ai-audit --demo
```

This writes `report.html`, `report.md`, and `findings.json` to `./demo-output` in under two seconds.

## CLI Usage

### Stage 1: Offline Threat Audit (`--demo`, `scan --input`, and CSV Export)

```bash
# Run bundled synthetic demo tenant with HTML, Markdown, JSON, and CSV reports
entra-ai-audit --demo --out ./demo-output --format html,md,json,csv

# Run demo tenant and fail CI if HIGH or CRITICAL findings are present (exit code 2)
entra-ai-audit --demo --out ./demo-output --fail-on high

# Scan an offline tenant snapshot directory or single JSON file (with CSV export)
entra-ai-audit scan --input ./fixtures/demo_tenant --out ./audit-output --format html,md,json,csv --fail-on critical

# Override evaluation timestamp deterministically
entra-ai-audit scan --input ./fixtures/demo_tenant --out ./audit-output --as-of 2026-06-15T00:00:00Z
```

When `csv` is included in `--format`, `findings.csv` is written in UTF-8 with deterministic ordering and columns: `finding_id, rule_id, severity, title, subject_name, subject_type, owasp_agentic, nist_nccoe, cyber_essentials, remediation_id`.

### Before-and-After Remediation Diff Mode (`diff`)

Compare a baseline `findings.json` against a post-remediation `findings.json` to track risk score improvements, remediated findings, persistent issues, and newly introduced regressions:

```bash
# Offline before-and-after demo comparing Severn Valley Logistics Ltd before and after remediation
entra-ai-audit diff --demo --out ./diff-output

# Compare two findings.json files and fail CI if any newly introduced HIGH or CRITICAL regression appears
entra-ai-audit diff \
  --baseline ./before/findings.json \
  --current ./after/findings.json \
  --out ./diff-output \
  --format html,md,json \
  --fail-on-new high
```

Diff outputs written to `--out`:

- `diff.html`: Self-contained, zero-JavaScript, strict-CSP HTML diff report with side-by-side inline SVG risk gauges, score delta banner, severity/category comparison tables, and sections for newly introduced, remediated, and persistent findings.
- `diff.md`: Markdown posture delta summary ready for pull requests and change-advisory tickets.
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
# Generate per-finding PowerShell 7 (-WhatIf default) scripts and remediation-index.md
entra-ai-audit remediate \
  --findings ./demo-output/findings.json \
  --out ./demo-output/remediation \
  --dry-run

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
| `1` | Input, schema validation, existing-ledger protection, or operational error. |
| `2` | Policy breach: findings met/exceeded `--fail-on` or `--fail-on-new` threshold, OR `reset-guard verify` returned `DENIED`. |
| `3` | Audit ledger integrity failure: `reset-guard audit-verify` detected tampering, broken linkage, or corrupt lines. |
| `4` | Graph auth/guardrail error: missing `[graph]` extra, MSAL authentication failure, or write scopes present under `--strict-readonly`. |

## Detection Rules (`NHI-001` to `NHI-012`)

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

Transitive permission sprawl (`NHI-001`) uses bounded breadth-first search (max depth 5) with cycle detection across `DERIVES_FROM_BLUEPRINT`, `DELEGATES_TO_PARENT`, `HAS_APP_ROLE`, and tenant-wide `HAS_OAUTH_GRANT` edges.

## Governance & Standards Mapping

All rule mappings live in `src/entra_ai_audit/mappings.py` and align with published 2025-2026 guidance:

1. **OWASP Top 10 for Agentic Applications for 2026** (published 9 December 2025, [genai.owasp.org](https://genai.owasp.org)): Maps findings to published IDs `ASI01` to `ASI10`.
2. **NIST NCCoE "Software and AI Agent Identity and Authorization"** (Concept Paper February 2026, Summary of Comments September 2026, [nccoe.nist.gov](https://www.nccoe.nist.gov)): Maps findings strictly to the four thematic capability areas citing `NIST NCCoE AI Agent Identity Concept Paper (Feb 2026)` without numbered practice-guide control IDs.
3. **UK Cyber Essentials** (NCSC Requirements for IT Infrastructure v3.3 and IASME Danzell question set, effective 27 April 2026, [ncsc.gov.uk](https://www.ncsc.gov.uk)): Maps NHI and privileged reset controls to the five published technical controls, primarily `User access control` (including mandatory cloud MFA and FIDO2/security key passwordless authentication) and `Secure configuration`.

## Deterministic Tenant Risk Score (0 to 100)

The residual exposure score aggregates capped category sub-scores using fixed severity weights (`CRITICAL = 18`, `HIGH = 10`, `MEDIUM = 4`, `LOW = 1`):

- **Agent & Delegation Escalation**: cap `35`
- **Privilege & OAuth Consent**: cap `30`
- **Lifecycle & Ownership**: cap `20`
- **Credential Hygiene**: cap `15`

Grade bands: `0 to 15` (`A`), `16 to 35` (`B`), `36 to 60` (`C`), `61 to 80` (`D`), `81 to 100` (`F`).

## Live Demo Site (GitHub Pages)

The repository includes a static, zero-upload GitHub Pages demo showcase generator (`scripts/build_demo_site.py`) that runs the real audit, diff, remediation, and reset-guard engines against the bundled synthetic `Severn Valley Logistics Ltd` fixtures. Every generated HTML page enforces a strict Content Security Policy with zero JavaScript and zero external assets.

Build and preview `site/` locally:

```bash
pip install .
python scripts/build_demo_site.py --out site
python -m http.server --directory site 8000
```

Then open `http://localhost:8000` in your browser. The generated `site/` directory is ignored by Git and rebuilt automatically on pushes to `main` via `.github/workflows/pages.yml`.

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
