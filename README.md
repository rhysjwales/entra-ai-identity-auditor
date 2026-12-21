# Entra AI Identity Threat Auditor (`entra-ai-audit`)

An offline-first, deterministic Microsoft Entra ID security auditor focused on AI agent blueprints, autonomous agents, service principals, managed identities, and non-human identity (NHI) attack paths.

- **Portfolio & Author**: [https://rhysj.wales](https://rhysj.wales) | [https://github.com/rhysjwales](https://github.com/rhysjwales)
- **Licence**: MIT (Copyright 2026 Rhys Jones)
- **Runtime**: Python 3.12+

## Privacy & Security Architecture

- **Offline by default**: Running `entra-ai-audit --demo` or `entra-ai-audit scan --input <path>` makes zero network connections and transmits zero telemetry. All identity graph analysis, scoring, and evidence rendering execute locally.
- **Read-only analysis**: Stage 1 evaluates local JSON tenant snapshots without requiring Azure credentials or mutating tenant state.
- **Strict-CSP, zero-JavaScript HTML reports**: Every generated `report.html` is a single self-contained file enforcing `default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:;` with pure-Python inline SVG blast-radius graphs and CSS-only severity filters.
- **Public-safe synthetic demo data**: The bundled `--demo` tenant (`Severn Valley Logistics Ltd`) uses RFC 2606 `.example` domains and deterministic placeholder GUIDs.

## Quickstart

Install in editable or standard mode inside a Python 3.12+ virtual environment:

```bash
pip install -e ".[dev]"
```

Run the bundled offline demonstration tenant (`Severn Valley Logistics Ltd`, evaluated as of `2026-06-15T00:00:00Z`):

```bash
entra-ai-audit --demo
```

This writes `report.html`, `report.md`, and `findings.json` to `./demo-output` in under two seconds.

### CLI Usage

```bash
# Run bundled synthetic demo tenant with custom output directory
entra-ai-audit --demo --out ./demo-output --format html,md,json

# Run demo tenant and fail CI if HIGH or CRITICAL findings are present (exit code 2)
entra-ai-audit --demo --out ./demo-output --fail-on high

# Scan an offline tenant snapshot directory or single JSON file
entra-ai-audit scan --input ./fixtures/demo_tenant --out ./audit-output --format html,md,json --fail-on critical

# Override evaluation timestamp deterministically
entra-ai-audit scan --input ./fixtures/demo_tenant --out ./audit-output --as-of 2026-06-15T00:00:00Z
```

### Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Scan succeeded and did not breach the `--fail-on` severity threshold. |
| `1` | Input, schema validation, or operational error. |
| `2` | Findings exist at or above the configured `--fail-on` severity threshold (`low`, `medium`, `high`, or `critical`). |

## Detection Rules (`NHI-001` to `NHI-012`)

| Rule ID | Title | Severity | Risk Category |
| --- | --- | --- | --- |
| `NHI-001` | Transitive / Inherited High-Privilege Escalation Chain | `CRITICAL` | Agent & Delegation Escalation |
| `NHI-002` | Unverified Publisher with Tenant-Wide Sensitive OAuth Consent | `CRITICAL` | Privilege & OAuth Consent |
| `NHI-003` | Direct Over-Privileged Application Permission on NHI | `CRITICAL` | Privilege & OAuth Consent |
| `NHI-004` | Orphaned High-Privilege Non-Human Identity | `HIGH` | Lifecycle & Ownership |
| `NHI-005` | Autonomous AI Agent Without Human Sponsor or Owner | `HIGH` | Agent & Delegation Escalation |
| `NHI-006` | Multi-Hop Agent Blueprint Delegation Sprawl | `HIGH` | Agent & Delegation Escalation |
| `NHI-007` | Managed Identity with Excessive Entra / Graph Privileges | `HIGH` | Privilege & OAuth Consent |
| `NHI-008` | Long-Lived Active Client Secret or Certificate | `MEDIUM` | Credential Hygiene |
| `NHI-009` | Expired Credential Retained on Active NHI | `MEDIUM` | Credential Hygiene |
| `NHI-010` | Stale / Inactive NHI with Active Credentials & Permissions | `MEDIUM` | Lifecycle & Ownership |
| `NHI-011` | Multi-Tenant Unverified Application with Sensitive Scopes | `MEDIUM` | Privilege & OAuth Consent |
| `NHI-012` | Active Credential Expiring Within 30 Days | `LOW` | Credential Hygiene |

Transitive permission sprawl (`NHI-001`) uses bounded breadth-first search (max depth 5) with cycle detection across `DERIVES_FROM_BLUEPRINT`, `DELEGATES_TO_PARENT`, `HAS_APP_ROLE`, and tenant-wide `HAS_OAUTH_GRANT` edges.

## Governance & Standards Mapping

All rule mappings live in `src/entra_ai_audit/mappings.py` and align with published 2025-2026 guidance:

1. **OWASP Top 10 for Agentic Applications for 2026** (published 9 December 2025, [genai.owasp.org](https://genai.owasp.org)): Maps findings to published IDs `ASI01` to `ASI10` (for example `ASI03 Identity and Privilege Abuse`, `ASI04 Agentic Supply Chain Vulnerabilities`, `ASI07 Insecure Inter-Agent Communication`, `ASI08 Cascading Failures`, `ASI09 Human-Agent Trust Exploitation`, and `ASI10 Rogue Agents`).
2. **NIST NCCoE "Software and AI Agent Identity and Authorization"** (Concept Paper February 2026, Summary of Comments September 2026, [nccoe.nist.gov](https://www.nccoe.nist.gov)): Because the final NIST NCCoE practice guide and numbered control IDs are not yet published, findings map strictly to the four thematic capability areas (`Agent Identification & Lifecycle`, `Authentication & Credential Hygiene`, `Scoped Authorization & Delegation`, and `Auditability & Human Oversight`) citing `NIST NCCoE AI Agent Identity Concept Paper (Feb 2026)`.
3. **UK Cyber Essentials** (NCSC Requirements for IT Infrastructure v3.3 and IASME Danzell question set, effective 27 April 2026, [ncsc.gov.uk](https://www.ncsc.gov.uk)): Maps NHI controls to the five published technical controls (`Firewalls`, `Secure configuration`, `Security update management`, `User access control`, `Malware protection`), primarily `User access control` and `Secure configuration`. Cloud services (Microsoft 365, Entra ID, SaaS) cannot be excluded from scope, MFA is mandatory on all cloud services (automatic fail if missing, Danzell A7.14 to A7.17), and passwordless authentication (FIDO2, security keys) is recognised under `User access control`.

## Deterministic Tenant Risk Score (0 to 100)

The residual exposure score aggregates capped category sub-scores using fixed severity weights (`CRITICAL = 18`, `HIGH = 10`, `MEDIUM = 4`, `LOW = 1`):

- **Agent & Delegation Escalation**: cap `35`
- **Privilege & OAuth Consent**: cap `30`
- **Lifecycle & Ownership**: cap `20`
- **Credential Hygiene**: cap `15`

Grade bands: `0 to 15` (`A`), `16 to 35` (`B`), `36 to 60` (`C`), `61 to 80` (`D`), `81 to 100` (`F`).

## Development & Verification

```bash
ruff check .
ruff format --check .
mypy src
pytest
```
