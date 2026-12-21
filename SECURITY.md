# Security Policy

## Security Model

`entra-ai-identity-auditor` is designed with a strict offline-first, least-privilege architecture across Stages 1, 2, and 3:

- **Offline analysis by default**: Both `entra-ai-audit --demo` and `entra-ai-audit scan --input <path>` perform zero network requests. All identity snapshot parsing, graph traversal, threat detection, and report generation execute locally on your workstation or CI runner.
- **Zero-JavaScript HTML reports**: Generated HTML Executive Evidence Reports enforce a strict Content Security Policy (`default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:;`) with zero embedded JavaScript and zero external CDN or asset loads.
- **Synthetic public-safe fixtures**: All bundled demo data uses fictional organisations (`Severn Valley Logistics Ltd` and `Cymru Cloud Widgets Ltd`) on RFC 2606 `.example` domains. Never commit real tenant snapshots, secrets, or personal data to source control.

### Stage 2: Helpdesk Reset Guard Ledger Guarantees & Limitations

- `entra-ai-audit reset-guard` enforces out-of-band verification tiers and writes both `APPROVED` and `DENIED` outcomes to `reset-audit.jsonl` using canonical SHA-256 hash chaining, exclusive `fcntl.flock` file locking, and `flush()` + `os.fsync()`.
- **Known hash-chain limits**: A pure local SHA-256 hash chain detects in-place modification, field edits, interior line deletion, insertion, and reordering, but **tail truncation (deleting the final `k` lines so the remaining prefix still validates cleanly) and a full rewrite from genesis are undetectable by the local hash chain alone** when an adversary holds write access to the local filesystem. Production deployments must anchor periodic `(sequence, entry_hash)` checkpoints externally (for example via real-time SIEM forwarding, immutable WORM cloud storage, or a signed daily checkpoint digest), verify that the ledger's latest `(sequence, entry_hash)` meets or advances beyond the last anchored checkpoint, and restrict host write permissions (for example `chattr +a`). See [docs/reset-guard-runbook.md](docs/reset-guard-runbook.md) for full operational mitigations.

### Stage 3: Remediation Script Safety

- `entra-ai-audit remediate` never mutates Microsoft Entra ID directly and defaults strictly to `--dry-run`.
- Every generated PowerShell 7 script enforces `#Requires -Version 7.2`, `[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]`, `$WhatIfPreference = $true` unless `-Execute` is explicitly supplied, a mandatory `Get-MgContext` tenant ID guardrail matching the audited tenant, explicit minimum Graph write scopes, pre-flight impact summaries, and rollback notes.
- Pack-specific remediation guardrails: AD-synced group scripts refuse Microsoft Graph mutation and emit on-premises Active Directory guidance; Conditional Access scripts create policies strictly in report-only mode (`enabledForReportingButNotEnforced`) with mandatory break-glass exclusions; PIM scripts enforce retention of at least 2 Global Administrators.
- All untrusted tenant strings interpolated into PowerShell single-quoted literals and comment blocks are escaped (including Unicode smart quotes and line breaks) to prevent script or comment-block injection.

### Stage 3: Read-Only Microsoft Graph Guarantees

- Optional live collection (`entra-ai-audit scan --graph`, requiring `entra-ai-identity-auditor[graph]`) requests strictly read-only scopes: `Application.Read.All`, `Directory.Read.All`, `AuditLog.Read.All`, and `DelegatedPermissionGrant.Read.All`.
- Under `--strict-readonly` (enabled by default), the client locally inspects JWT `scp` and `roles` claims against a strict allowlist of approved read-only scopes before querying data and aborts with exit code `4` if any unapproved, write, or management permission is present on the token.
- Access tokens, client secrets, and certificate private keys are never logged, printed, or written into exported snapshots. Pagination `@odata.nextLink` URLs are restricted strictly to `https://graph.microsoft.com`.

## Supported Versions

| Version | Supported |
| --- | --- |
| `2.0.x` | Yes |
| `< 2.0.0` | No |

## Reporting a Vulnerability

If you discover a security vulnerability in this project (for example, an HTML/SVG escaping issue, a CSP bypass, a PowerShell escaping bug, a token-guardrail bypass, or a dependency vulnerability), please report it responsibly via GitHub Security Advisories or private repository contact through https://github.com/rhysjwales.

Please do not disclose unpatched security vulnerabilities in public issues. Include:

1. A concise description of the issue and affected component.
2. Minimal reproduction steps using synthetic `.example` fixture data.
3. The observed behaviour and expected secure behaviour.
