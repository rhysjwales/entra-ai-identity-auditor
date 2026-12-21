# Optional Read-Only Microsoft Graph Ingestion Guide

Live Microsoft Graph collection is an optional Stage 3 capability. The core `entra-ai-audit` CLI remains strictly offline-first with zero cloud SDK overhead unless you explicitly install the `[graph]` extra.

## 1. Installation

Install the optional `httpx` and `msal` dependencies:

```bash
pip install "entra-ai-identity-auditor[graph]"
```

If `[graph]` is not installed and you invoke `entra-ai-audit scan --graph`, the CLI exits cleanly with code `4` and displays installation instructions.

## 2. Strict Least-Privilege Read-Only Permissions

`entra-ai-audit scan --graph` requests **only** four read-only Microsoft Graph permissions and **never** requests write or role-management permissions:

| Permission | Type | Purpose |
| --- | --- | --- |
| `Application.Read.All` | Delegated or Application | Read service principals, applications, credential metadata (never secret values), owners, and app role assignments. |
| `Directory.Read.All` | Delegated or Application | Read organisation metadata, users, directory role memberships, managed identities, and agent identity directory objects. |
| `AuditLog.Read.All` | Delegated or Application | Read sign-in activity timestamps (`signInActivity` and `servicePrincipalSignInActivities`) to detect stale NHIs (`NHI-010`). |
| `DelegatedPermissionGrant.Read.All` | Delegated or Application | Read `oauth2PermissionGrants` to detect unverified tenant-wide consent (`NHI-002`). |

### Mandatory Read-Only Token Guardrail (`--strict-readonly`)

Before issuing any Microsoft Graph data queries, the client decodes the JWT access token's `scp` and `roles` claims locally without logging or writing the token. Under `--strict-readonly` (enabled by default):

- If any write or management permission is detected (`*.ReadWrite.*`, `*.Manage*`, `RoleManagement.*`, `*.Write*`, `*.FullControl*`, `Mail.Send`), the CLI aborts immediately with exit code `4`.
- To override intentionally in a lab environment where a shared token carries broader claims, pass `--allow-broad-token`.

## 3. Entra ID App Registration Setup

### Option A: Delegated Read-Only Sign-In (`device-code` or `interactive`)

1. In Microsoft Entra admin centre, register a single-tenant application (for example `Entra AI Identity Auditor (Read-Only)`).
2. Under **Authentication**, enable **Allow public client flows** for `device-code` or configure a `http://localhost` redirect URI for `interactive`.
3. Under **API permissions**, add the four **Delegated** Microsoft Graph permissions listed in Section 2 and grant admin consent.
4. Confirm zero write permissions are present on the registration.

### Option B: Unattended App-Only Certificate Auth (`client-credentials`)

1. Register a single-tenant application and upload an X.509 certificate public key (`.cer`). Keep the PEM certificate + private key on a secured runner with `0600` permissions.
2. Add the four **Application** Microsoft Graph permissions listed in Section 2 and grant admin consent.
3. Pass `--cert-path /path/to/auditor.pem` (or provide `ENTRA_AUDIT_CLIENT_SECRET` via environment variable; secrets are never accepted as CLI flags).

## 4. Running Live Collection & Repeatable Offline Snapshots

```bash
# Interactive device-code flow (default), saving a local snapshot for offline re-audits
entra-ai-audit scan \
  --graph \
  --tenant-id 11111111-2222-4333-8444-555555555555 \
  --client-id 2a000000-0000-4000-8000-000000000005 \
  --auth-mode device-code \
  --snapshot-out ./snapshots/live-2026-06-15 \
  --out ./audit-output/live-2026-06-15

# Repeatable offline re-audit against the saved snapshot (zero network calls)
entra-ai-audit scan \
  --input ./snapshots/live-2026-06-15 \
  --out ./audit-output/reaudit

# Unattended client-credentials flow with PEM certificate
entra-ai-audit scan \
  --graph \
  --tenant-id 11111111-2222-4333-8444-555555555555 \
  --client-id 2a000000-0000-4000-8000-000000000005 \
  --auth-mode client-credentials \
  --cert-path /etc/entra-audit/auditor.pem \
  --snapshot-out ./snapshots/ci-snapshot \
  --fail-on high
```

## 5. Pagination, Rate-Limit Handling & Beta Degradation

- **Pagination**: Follows `@odata.nextLink` automatically across all pages up to `--max-pages` (default `500`), rejecting any next-link pointing outside `https://graph.microsoft.com`.
- **Throttling & Backoff**: Respects `Retry-After` on HTTP `429`, `503`, and `504` (clamped to `1` to `120` seconds) with capped exponential backoff (`2s` to `60s`, max `5` retries).
- **Graceful Beta Degradation**: Preview/beta endpoints (`/beta/reports/servicePrincipalSignInActivities` and `/beta/servicePrincipals?$filter=isof('microsoft.graph.agentIdentity')`) degrade cleanly with an informational warning on HTTP `400`, `403`, or `404` so tenants without Entra ID P1/P2 audit licences or preview Agent ID APIs still complete the audit cleanly.
- **Secret Hygiene**: Access tokens, client secrets, and private keys are never logged, printed to stdout/stderr, or written to snapshot files.
