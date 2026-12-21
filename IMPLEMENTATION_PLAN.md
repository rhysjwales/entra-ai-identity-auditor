# AI Identity Threat Auditor (`entra-ai-identity-auditor`) - Engineering Specification & Implementation Plan

- **Project**: AI Identity Threat Auditor (`entra-ai-identity-auditor`)
- **CLI Entrypoint**: `entra-ai-audit`
- **Repository & Portfolio**: https://github.com/rhysjwales | https://rhysj.wales
- **Target Runtime**: Python 3.12+ (with generated PowerShell 7 / `Microsoft.Graph` remediation scripts)
- **Licence**: MIT
- **Status**: Engineering specification (Stage 1 implemented)

## Table of Contents

1. [Executive Overview & Positioning](#1-executive-overview--positioning)
2. [Recommended Tech Stack & Repository Layout](#2-recommended-tech-stack--repository-layout)
3. [Core Data Models (Concrete Schemas)](#3-core-data-models-concrete-schemas)
4. [Offline-First Synthetic Entra Tenant Fixture (`--demo`)](#4-offline-first-synthetic-entra-tenant-fixture---demo)
5. [Optional Read-Only Microsoft Graph Ingestion Mode](#5-optional-read-only-microsoft-graph-ingestion-mode)
6. [AI Agent & Non-Human Identity (NHI) Threat Detection Engine](#6-ai-agent--non-human-identity-nhi-threat-detection-engine)
7. [Attack-Path & Governance Control Mapping + Report Layout](#7-attack-path--governance-control-mapping--report-layout)
8. [CLI Command Design & UX](#8-cli-command-design--ux)
9. [Stage 2: Deepfake-Resistant Helpdesk Reset Guard](#9-stage-2-deepfake-resistant-helpdesk-reset-guard)
10. [Stage 3: Least-Privilege Remediation Script Generator](#10-stage-3-least-privilege-remediation-script-generator)
11. [Stage 1-3 Build Plan, Testing & Verification Strategy](#11-stage-1-3-build-plan-testing--verification-strategy)

---

## 1. Executive Overview & Positioning

### 1.1 Why This Tool Matters in 2026-2027

Across 2026 and 2027, Microsoft Entra ID tenants in both UK SMEs and enterprise estates have experienced rapid growth in non-human identities (NHIs): service principals, managed identities, workload federations, and newly introduced AI agent identities and agent blueprints (such as Microsoft Entra Agent ID models). While human users are increasingly protected by Conditional Access, phishing-resistant FIDO2 authentication, and Privileged Identity Management (PIM), non-human and agentic identities remain a primary governance blind spot.

Four converging threat patterns make a dedicated, offline-first Entra AI Identity Threat Auditor essential:

1. **Transitive and Inherited Agent Permission Sprawl ("BluePhishing"-style Escalation)**: Low-trust or unverified AI agent blueprints frequently delegate execution through parent applications or shared automation service principals. As highlighted in public identity threat research (including Proofpoint's "BluePhishing" class of identity-chain abuse), an attacker who compromises or tricks a seemingly low-privilege AI agent can traverse parent-child delegation links to exercise high-privilege Microsoft Graph application roles (`RoleManagement.ReadWrite.Directory`, `Mail.ReadWrite`, `Application.ReadWrite.All`).
2. **Orphaned and Unowned Non-Human Identities**: Legacy automation apps, user-assigned managed identities, and rapidly prototyped AI agents routinely outlive their creators. When human owners leave the organisation or are disabled, the NHI continues running with persistent privileges and no accountable sponsor.
3. **Unverified OAuth Publishers and Long-Lived Secrets**: Tenant-wide (`AllPrincipals`) OAuth consent granted to unverified multi-tenant applications, combined with multi-year client secrets and unrotated expired credentials, expands blast radius far beyond least privilege.
4. **AI-Assisted Helpdesk Social Engineering**: Real-time voice cloning and synthetic media have eroded legacy phone-based IT helpdesk identity verification. Adversaries target service desks to trigger password resets, MFA re-registration, or Temporary Access Pass issuance against privileged users.

UK SMEs, cyber governance practitioners, and enterprise IAM teams need a transparent, deterministic tool that analyses Entra ID snapshots offline without sending tenant metadata to third-party SaaS platforms, produces board-ready and auditor-ready evidence, enforces out-of-band helpdesk reset checks, and generates safe dry-run remediation scripts.

### 1.2 Complementary Positioning Alongside `ai-identity-risk-check`

This project is designed as the deeper engineering companion to `ai-identity-risk-check` (published at https://github.com/rhysjwales and https://rhysj.wales):

| Capability | `ai-identity-risk-check` | `entra-ai-identity-auditor` (`entra-ai-audit`) |
| --- | --- | --- |
| Delivery model | Zero-install browser-based rapid triage tool | Offline-first Python 3.12+ CLI for IAM engineers, auditors, and CI/CD pipelines |
| Input depth | Quick interactive self-assessment / light checklist | Full Entra ID entity graph (`HumanUser`, `ServicePrincipal`, `ManagedIdentity`, `AgentBlueprint`, OAuth grants, app role assignments, credentials) |
| Detection engine | High-level risk posture screening | Deterministic 12-rule engine (`NHI-001` to `NHI-012`) with bounded BFS graph traversal for transitive attack paths |
| Evidence artefacts | Instant in-browser summary | Self-contained single-file HTML Executive Evidence Report (strict CSP, inline SVG attack graph), Markdown report, and canonical JSON findings |
| Live tenant integration | None | Optional `[graph]` read-only Microsoft Graph ingestion and repeatable local snapshot exporter |
| Operational controls | Advisory guidance | Stage 2 deepfake-resistant Helpdesk Reset Guard with SHA-256 hash-chained audit log; Stage 3 dry-run PowerShell 7 remediation script generator |

### 1.3 Core Engineering Principles

- **Offline-first and deterministic**: Every detection rule, risk score, finding ID, and SVG layout produces byte-for-byte repeatable results for a fixed `as_of_date` and snapshot input. Zero network calls are made during offline analysis or `--demo` mode.
- **Read-only by default**: Live Microsoft Graph ingestion strictly uses read-only permissions. Remediation output strictly defaults to `-WhatIf` dry-run PowerShell scripts that require explicit administrator review before execution.
- **Zero external runtime dependencies in reports**: The HTML report uses zero CDNs, zero external fonts, and zero JavaScript, enforced by a strict Content Security Policy.
- **100% public-safe**: All bundled fixtures, examples, and tests use fictional UK SME tenants (`Severn Valley Logistics Ltd` and `Cymru Cloud Widgets Ltd`) with RFC 2606 `.example` domains and deterministic placeholder GUIDs.

---

## 2. Recommended Tech Stack & Repository Layout

### 2.1 Technology Stack

| Component | Recommended Tooling | Version Constraint | Rationale |
| --- | --- | --- | --- |
| Language & Runtime | Python | `>=3.12,<3.14` | Modern type syntax (`type`, `StrEnum`, improved `typing`), fast startup, broad enterprise IAM adoption, clean cross-platform CI execution. |
| CLI Framework | `typer` + `rich` | `typer>=0.12,<1.0`, `rich>=13.7,<15.0` | Type-annotated subcommands, automatic help generation, structured terminal tables and exit-code handling. |
| Data Validation & Schemas | `pydantic` | `>=2.7,<3.0` | Strict runtime validation of untrusted Graph/JSON inputs, canonical JSON serialisation, immutable models, clear schema errors. |
| Report Templating | `jinja2` | `>=3.1,<4.0` | Auto-escaped HTML rendering (`select_autoescape(["html", "xml"])`) and clean Markdown report generation with zero Node.js/npm build chain. |
| Optional Graph Extra (`[graph]`) | `httpx`, `msal` | `httpx>=0.27,<1.0`, `msal>=1.28,<2.0` | Async/sync HTTP client with explicit timeout and retry handling; official Microsoft Authentication Library for device-code, interactive, and client-credential flows. |
| Remediation Output | PowerShell 7 + `Microsoft.Graph` | PowerShell `>=7.2` | Native operational language of Entra ID administrators; keeps Python analysis strictly separated from tenant mutations. |
| Testing & Quality | `pytest`, `pytest-cov`, `ruff`, `mypy` | `pytest>=8.0`, `ruff>=0.5`, `mypy>=1.10` | Fast unit/regression/scale tests, unified linting and formatting, strict static typing. |
| Packaging | `pyproject.toml` (`hatchling`) | PEP 621 standard | Clean `src/` layout, console script entrypoint `entra-ai-audit`, optional `[graph]` and `[dev]` dependency groups. |

### 2.2 Why Python 3.12+ Alongside PowerShell 7 Remediation

Separating the **analysis engine** (Python 3.12+) from **tenant remediation execution** (generated PowerShell 7 scripts) provides a deliberate security and engineering boundary:

1. **Strong data modelling and graph analysis**: Pydantic v2 validates complex nested Entra JSON schemas cleanly, and Python's standard library (`collections.deque`, `hashlib`, `pathlib`, `json`) makes deterministic BFS attack-path analysis and SHA-256 hash chaining concise, testable, and fast.
2. **Portable offline execution**: Auditors and CI runners on Linux, macOS, and Windows can run `entra-ai-audit` without installing heavy PowerShell Graph SDK module suites (`Microsoft.Graph` exceeds dozens of submodules).
3. **Operational alignment for remediation**: Entra ID administrators already govern tenant changes through PowerShell 7, `SupportsShouldProcess` (`-WhatIf`), and change-control tickets. Generating standalone, readable `.ps1` scripts ensures the auditor binary itself never needs write credentials.

### 2.3 Self-Contained HTML Report & Strict CSP

The HTML Executive Evidence Report intentionally avoids React, Vite, Tailwind build pipelines, and remote CDNs. Jinja2 compiles a single standalone `.html` file containing inline CSS and Python-generated inline SVG graphics, guarded by the following mandatory `<meta>` Content Security Policy:

```html
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:;">
```

Because `script-src` falls back to `default-src 'none'`, **no JavaScript is permitted or emitted anywhere in the report**. Interactive filtering and progressive disclosure are implemented entirely with semantic HTML (`<details>`, `<summary>`, `<input type="radio">`) and pure CSS selectors.

### 2.4 Proposed Repository Layout

```text
entra-ai-identity-auditor/
├── .github/
│   └── workflows/
│       └── ci.yml                       # Lint, typecheck, pytest, CSP check, public-safety check, --demo smoke test
├── docs/
│   ├── architecture.md                  # Graph model, scoring rationale, CSP architecture
│   ├── graph-permissions.md             # Least-privilege Entra app registration guide for [graph] mode
│   └── reset-guard-runbook.md           # Stage 2 helpdesk SOP countering voice-clone social engineering
├── fixtures/
│   └── demo_tenant/
│       ├── tenant_metadata.json         # Fictional UK SME tenant metadata and fixed as_of_date
│       ├── users.json                   # 5 fictional human users (admins, manager, analyst, disabled former admin)
│       ├── service_principals.json      # 5 service principals (Graph API, parent hub, unverified SaaS, legacy ERP, healthy HR)
│       ├── managed_identities.json      # 2 managed identities (over-privileged DWH MI, healthy KV reader MI)
│       ├── agent_blueprints.json        # 4 AI agent blueprints (BluePhishing chain, autonomous child, shadow triage, healthy FAQ)
│       ├── oauth2_permission_grants.json # 3 OAuth2 delegated grants
│       ├── app_role_assignments.json    # 5 application role assignments
│       └── expected_findings.json       # Golden expected-findings manifest for regression tests
├── src/
│   └── entra_ai_audit/
│       ├── __init__.py                  # Package version (__version__)
│       ├── __main__.py                  # Enables `python -m entra_ai_audit`
│       ├── cli.py                       # Typer CLI commands (--demo, scan, reset-guard, remediate)
│       ├── models/
│       │   ├── __init__.py
│       │   ├── enums.py                 # Severity, PrincipalType, CredentialType, EdgeType, ResetTier, etc.
│       │   ├── entities.py              # HumanUser, ServicePrincipal, ManagedIdentity, AgentBlueprint, Credential
│       │   ├── permissions.py           # OAuth2PermissionGrant, AppRoleAssignment, PermissionEdge
│       │   ├── findings.py              # ControlMapping, AuditFinding, CategoryScore, TenantRiskSummary, AuditReport
│       │   ├── snapshot.py              # TenantMetadata, TenantSnapshot
│       │   └── reset_guard.py           # ResetPolicyConfig, ResetVerificationRecord
│       ├── ingest/
│       │   ├── __init__.py
│       │   ├── loader.py                # Offline JSON directory/file loader + bundled demo fixture resolver
│       │   ├── graph_client.py          # Optional [graph] httpx + msal read-only client with pagination & 429 backoff
│       │   └── snapshot_writer.py       # Deterministic local snapshot export
│       ├── engine/
│       │   ├── __init__.py
│       │   ├── catalogue.py             # Sensitive Graph App Roles & Delegated Scopes (Tier 0 / Tier 1)
│       │   ├── graph_builder.py         # Converts TenantSnapshot into deterministic PermissionEdge graph
│       │   ├── traversal.py             # Bounded BFS attack-path discovery with cycle detection
│       │   ├── rules.py                 # Deterministic NHI-001 through NHI-012 evaluators + deduplication
│       │   ├── scoring.py               # Transparent 0-100 Tenant Risk Score calculator & grade bands
│       │   └── runner.py                # Orchestrates snapshot -> graph -> rules -> mappings -> score -> AuditReport
│       ├── mapping/
│       │   ├── __init__.py
│       │   └── frameworks.py            # Rule-to-control mappings (OWASP Agentic 2026, NIST NCCoE, UK Cyber Essentials)
│       ├── reporting/
│       │   ├── __init__.py
│       │   ├── svg_graph.py             # Pure-Python deterministic inline SVG attack-path & blast-radius renderer
│       │   ├── html_renderer.py         # Jinja2 single-file HTML report builder with strict CSP
│       │   ├── markdown_renderer.py     # GitHub/PR/ticket Markdown evidence report builder
│       │   └── json_renderer.py         # Canonical JSON findings exporter
│       ├── reset_guard/                 # Stage 2
│       │   ├── __init__.py
│       │   ├── policy.py                # Policy tier loader and check evaluator
│       │   ├── ledger.py                # Append-only SHA-256 hash-chained JSONL writer & canonicaliser
│       │   └── verifier.py              # `audit-verify` integrity checker
│       ├── remediation/                 # Stage 3
│       │   ├── __init__.py
│       │   ├── generator.py             # Maps findings to dry-run PowerShell 7 script files + manifest
│       │   └── templates/               # Jinja2 `.ps1.j2` templates with `-WhatIf` default & rollback notes
│       └── templates/
│           ├── executive_report.html.j2 # Self-contained HTML/CSS/SVG report template
│           └── audit_report.md.j2       # Markdown evidence report template
├── tests/
│   ├── conftest.py
│   ├── test_models.py
│   ├── test_rules.py
│   ├── test_traversal.py
│   ├── test_scoring.py
│   ├── test_demo_golden.py
│   ├── test_reporting_csp.py
│   ├── test_scale_performance.py
│   ├── test_reset_guard.py              # Stage 2
│   ├── test_remediation.py              # Stage 3
│   ├── test_graph_client.py             # Stage 3 (mocked httpx/msal)
│   └── test_public_safety.py            # Automated check for dashes, personal/employer leaks, offline assets
├── AGENTS.md                            # Coding-agent instructions and repository conventions
├── IMPLEMENTATION_PLAN.md               # This engineering specification
├── LICENSE                              # MIT Licence
├── pyproject.toml                       # Package metadata, dependencies, ruff/mypy/pytest config
├── README.md                            # Project overview, quickstart (`--demo`), architecture diagram
└── SECURITY.md                          # Vulnerability disclosure policy & read-only security model
```

---

## 3. Core Data Models (Concrete Schemas)

All models use Pydantic v2 with strict validation (`ConfigDict(extra="forbid", frozen=True)` for snapshot and finding artefacts so analysis never mutates input entities). Timestamps are normalised to timezone-aware UTC `datetime` objects.

### 3.1 Shared Enums (`src/entra_ai_audit/models/enums.py`)

```python
from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class PrincipalType(StrEnum):
    HUMAN_USER = "HumanUser"
    SERVICE_PRINCIPAL = "ServicePrincipal"
    MANAGED_IDENTITY = "ManagedIdentity"
    AGENT_BLUEPRINT = "AgentBlueprint"
    RESOURCE_API = "ResourceApi"


class CredentialType(StrEnum):
    SECRET = "Secret"
    CERTIFICATE = "Certificate"


class ManagedIdentityType(StrEnum):
    SYSTEM_ASSIGNED = "SystemAssigned"
    USER_ASSIGNED = "UserAssigned"


class ConsentType(StrEnum):
    ALL_PRINCIPALS = "AllPrincipals"
    PRINCIPAL = "Principal"


class TrustTier(StrEnum):
    VERIFIED = "Verified"
    INTERNAL = "Internal"
    UNVERIFIED = "Unverified"


class EdgeType(StrEnum):
    DELEGATES_TO_PARENT = "DELEGATES_TO_PARENT"
    DERIVES_FROM_BLUEPRINT = "DERIVES_FROM_BLUEPRINT"
    HAS_APP_ROLE = "HAS_APP_ROLE"
    HAS_OAUTH_GRANT = "HAS_OAUTH_GRANT"
    OWNED_BY = "OWNED_BY"
    SPONSORED_BY = "SPONSORED_BY"


class RiskCategory(StrEnum):
    AGENT_DELEGATION = "Agent & Delegation Escalation"
    PRIVILEGE_CONSENT = "Privilege & OAuth Consent"
    LIFECYCLE_OWNERSHIP = "Lifecycle & Ownership"
    CREDENTIAL_HYGIENE = "Credential Hygiene"


class ResetTier(StrEnum):
    STANDARD = "standard"
    PRIVILEGED = "privileged"


class VerificationMethod(StrEnum):
    ENTRA_VERIFIED_ID = "entra_verified_id"
    MANAGER_CALLBACK = "manager_callback"
    PEER_ADMIN_CALLBACK = "peer_admin_callback"
    FIDO2_STEP_UP = "fido2_step_up"
    OUT_OF_BAND_TOKEN = "out_of_band_token"


class VerificationOutcome(StrEnum):
    APPROVED = "APPROVED"
    DENIED = "DENIED"
```

### 3.2 Entity & Credential Models (`src/entra_ai_audit/models/entities.py`)

```python
from datetime import datetime, timezone
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .enums import CredentialType, ManagedIdentityType, TrustTier


def _ensure_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class Credential(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    key_id: str = Field(..., min_length=1, description="Unique Entra keyId GUID.")
    display_name: str = Field(default="", description="Human-readable credential label.")
    credential_type: CredentialType
    start_date_time: datetime
    end_date_time: datetime
    custom_key_identifier: str | None = None

    @field_validator("start_date_time", "end_date_time")
    @classmethod
    def _normalise_utc(cls, value: datetime) -> datetime:
        result = _ensure_utc(value)
        assert result is not None
        return result

    @model_validator(mode="after")
    def _validate_window(self) -> "Credential":
        if self.end_date_time <= self.start_date_time:
            raise ValueError("end_date_time must be strictly after start_date_time")
        return self

    @property
    def lifetime_days(self) -> int:
        return (self.end_date_time - self.start_date_time).days

    def age_days(self, as_of: datetime) -> int:
        return max(0, (_ensure_utc(as_of) - self.start_date_time).days)  # type: ignore[operator]

    def days_until_expiry(self, as_of: datetime) -> int:
        return (self.end_date_time - _ensure_utc(as_of)).days  # type: ignore[operator]

    def is_expired(self, as_of: datetime) -> bool:
        return self.end_date_time < _ensure_utc(as_of)  # type: ignore[operator]

    def is_expiring_soon(self, as_of: datetime, window_days: int = 30) -> bool:
        remaining = self.days_until_expiry(as_of)
        return 0 <= remaining <= window_days


class HumanUser(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(..., min_length=1)
    user_principal_name: str = Field(..., min_length=3)
    display_name: str = Field(..., min_length=1)
    account_enabled: bool = True
    is_privileged: bool = False
    directory_roles: tuple[str, ...] = ()
    mfa_registered: bool = True
    fido2_registered: bool = False
    department: str = ""
    last_sign_in_date_time: datetime | None = None

    @field_validator("last_sign_in_date_time")
    @classmethod
    def _normalise_signin(cls, value: datetime | None) -> datetime | None:
        return _ensure_utc(value)


class ServicePrincipal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(..., min_length=1, description="Object ID in the tenant.")
    app_id: str = Field(..., min_length=1, description="Application (client) ID.")
    display_name: str = Field(..., min_length=1)
    service_principal_type: str = Field(default="Application")
    account_enabled: bool = True
    verified_publisher: bool = False
    publisher_name: str | None = None
    app_owner_organization_id: str | None = None
    sign_in_audience: str = Field(default="AzureADMyOrg")
    owner_ids: tuple[str, ...] = ()
    credentials: tuple[Credential, ...] = ()
    tags: tuple[str, ...] = ()
    created_date_time: datetime | None = None
    last_sign_in_date_time: datetime | None = None

    @field_validator("created_date_time", "last_sign_in_date_time")
    @classmethod
    def _normalise_dates(cls, value: datetime | None) -> datetime | None:
        return _ensure_utc(value)


class ManagedIdentity(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(..., min_length=1)
    app_id: str = Field(..., min_length=1)
    display_name: str = Field(..., min_length=1)
    identity_type: ManagedIdentityType
    azure_resource_id: str = Field(..., min_length=1)
    account_enabled: bool = True
    owner_ids: tuple[str, ...] = ()
    created_date_time: datetime | None = None
    last_sign_in_date_time: datetime | None = None

    @field_validator("created_date_time", "last_sign_in_date_time")
    @classmethod
    def _normalise_dates(cls, value: datetime | None) -> datetime | None:
        return _ensure_utc(value)


class AgentBlueprint(BaseModel):
    """Represents an Entra Agent ID / AI agent blueprint or derived autonomous agent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(..., min_length=1, description="Object ID of the agent identity.")
    blueprint_id: str = Field(..., min_length=1, description="Logical blueprint identifier.")
    app_id: str = Field(..., min_length=1)
    display_name: str = Field(..., min_length=1)
    publisher_verified: bool = False
    trust_tier: TrustTier = TrustTier.UNVERIFIED
    parent_principal_id: str | None = Field(
        default=None,
        description="Parent ServicePrincipal ID through which permissions may be delegated/inherited.",
    )
    delegated_from_blueprint_id: str | None = Field(
        default=None,
        description="Parent AgentBlueprint ID from which this child agent derives authority.",
    )
    child_agent_ids: tuple[str, ...] = ()
    sponsor_user_ids: tuple[str, ...] = ()
    owner_ids: tuple[str, ...] = ()
    autonomous_execution: bool = False
    tool_scopes: tuple[str, ...] = ()
    credentials: tuple[Credential, ...] = ()
    account_enabled: bool = True
    created_date_time: datetime | None = None
    last_sign_in_date_time: datetime | None = None

    @field_validator("created_date_time", "last_sign_in_date_time")
    @classmethod
    def _normalise_dates(cls, value: datetime | None) -> datetime | None:
        return _ensure_utc(value)
```

### 3.3 Permission & Graph Edge Models (`src/entra_ai_audit/models/permissions.py`)

```python
from datetime import datetime, timezone
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .enums import ConsentType, EdgeType, PrincipalType


class OAuth2PermissionGrant(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(..., min_length=1)
    client_id: str = Field(
        ..., min_length=1, description="Object ID of requesting SP or AgentBlueprint."
    )
    consent_type: ConsentType
    principal_id: str | None = Field(
        default=None,
        description="Human user ID when consent_type is Principal; null when AllPrincipals.",
    )
    resource_id: str = Field(
        ..., min_length=1, description="Object ID of target resource SP (e.g. Graph)."
    )
    scope: str = Field(default="", description="Space-delimited OAuth2 delegated scopes.")

    @property
    def scopes(self) -> tuple[str, ...]:
        return tuple(sorted({s.strip() for s in self.scope.split() if s.strip()}))


class AppRoleAssignment(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(..., min_length=1)
    principal_id: str = Field(..., min_length=1)
    principal_type: PrincipalType
    resource_id: str = Field(..., min_length=1)
    app_role_id: str = Field(..., min_length=1)
    app_role_value: str = Field(
        ..., min_length=1, description="e.g. RoleManagement.ReadWrite.Directory"
    )
    created_date_time: datetime | None = None

    @field_validator("created_date_time")
    @classmethod
    def _normalise_utc(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class PermissionEdge(BaseModel):
    """Directed edge used by the deterministic BFS attack-path engine."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_id: str
    source_name: str
    source_type: PrincipalType
    target_id: str
    target_name: str
    target_type: PrincipalType
    edge_type: EdgeType
    permission: str = Field(
        default="", description="Role value, delegated scope, or delegation label."
    )
    consent_type: ConsentType | None = None
    is_privileged: bool = False
    evidence_ref: str = Field(default="", description="Source record ID for traceability.")
```

### 3.4 Findings, Governance Mapping & Snapshot Models (`findings.py` and `snapshot.py`)

| Model | Field | Type | Constraints / Purpose |
| --- | --- | --- | --- |
| `ControlMapping` | `framework` | `str` | One of `"OWASP Agentic Top 10 (2026)"`, `"NIST NCCoE AI Agent Identity"`, `"UK Cyber Essentials"`. |
| `ControlMapping` | `control_id` | `str` | Short identifier or thematic tag; flagged if verification is required. |
| `ControlMapping` | `control_name` | `str` | Descriptive control or category title. |
| `ControlMapping` | `verification_note` | `str` | Explicitly marks `"verify against published source"` where official clause wording is pending or subject to revision. |
| `AuditFinding` | `finding_id` | `str` | Deterministic stable ID: `FND-{rule_id}-{sha256_12}`. |
| `AuditFinding` | `rule_id` | `str` | Rule code `NHI-001` through `NHI-012`. |
| `AuditFinding` | `title` | `str` | Concise human-readable title. |
| `AuditFinding` | `severity` | `Severity` | `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`. |
| `AuditFinding` | `category` | `RiskCategory` | One of the four scoring categories. |
| `AuditFinding` | `subject_id` | `str` | Object ID of primary implicated principal. |
| `AuditFinding` | `subject_name` | `str` | Display name of primary implicated principal. |
| `AuditFinding` | `subject_type` | `PrincipalType` | Entity type of primary subject. |
| `AuditFinding` | `summary` | `str` | Executive-friendly explanation of the risk. |
| `AuditFinding` | `attack_path` | `tuple[str, ...]` | Ordered human-readable chain of nodes/permissions (empty for non-traversal findings). |
| `AuditFinding` | `attack_edges` | `tuple[PermissionEdge, ...]` | Structured edges for inline SVG attack-path rendering. |
| `AuditFinding` | `control_mappings` | `tuple[ControlMapping, ...]` | Mapped framework controls. |
| `AuditFinding` | `remediation_id` | `str` | Links to Stage 3 remediation template (`REM-001` to `REM-012`). |
| `AuditFinding` | `evidence` | `dict[str, Any]` | Structured evidence payload (credential IDs, expiry dates, scopes, hop count, owner IDs). |
| `TenantMetadata` | `tenant_id` | `str` | Entra tenant GUID. |
| `TenantMetadata` | `tenant_display_name` | `str` | Organisation display name. |
| `TenantMetadata` | `primary_domain` | `str` | Primary verified domain (e.g. `severnvalleylogistics.example`). |
| `TenantMetadata` | `as_of_date` | `datetime` | Fixed reference UTC timestamp for deterministic age/expiry/staleness checks. |
| `TenantMetadata` | `source_mode` | `str` | `"demo"`, `"offline_snapshot"`, or `"microsoft_graph"`. |
| `TenantMetadata` | `schema_version` | `str` | `"1.0.0"`. |
| `TenantSnapshot` | `metadata` | `TenantMetadata` | Tenant context and reference timestamp. |
| `TenantSnapshot` | `users` | `tuple[HumanUser, ...]` | All human users in scope. |
| `TenantSnapshot` | `service_principals` | `tuple[ServicePrincipal, ...]` | All service principals including resource APIs. |
| `TenantSnapshot` | `managed_identities` | `tuple[ManagedIdentity, ...]` | System-assigned and user-assigned managed identities. |
| `TenantSnapshot` | `agent_blueprints` | `tuple[AgentBlueprint, ...]` | AI agent blueprints and derived autonomous agents. |
| `TenantSnapshot` | `oauth2_permission_grants` | `tuple[OAuth2PermissionGrant, ...]` | Delegated permission grants. |
| `TenantSnapshot` | `app_role_assignments` | `tuple[AppRoleAssignment, ...]` | Application role assignments. |

`TenantSnapshot` includes a Pydantic `@model_validator(mode="after")` verifying that entity IDs are unique across `users`, `service_principals`, `managed_identities`, and `agent_blueprints` so graph edges never collide.

### 3.5 Stage 2 Reset Verification Record (`src/entra_ai_audit/models/reset_guard.py`)

```python
from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field

from .enums import ResetTier, VerificationMethod, VerificationOutcome


class ResetVerificationRecord(BaseModel):
    """Single tamper-evident append-only entry in reset-audit.jsonl."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = Field(default="1.0.0")
    sequence: int = Field(..., ge=1, description="Monotonically increasing 1-based log index.")
    timestamp_utc: datetime
    ticket_id: str = Field(..., min_length=1, max_length=64)
    operator_id: str = Field(..., min_length=1, max_length=128)
    target_user_id: str = Field(..., min_length=1)
    target_upn: str = Field(..., min_length=3)
    policy_tier: ResetTier
    checks_required: tuple[VerificationMethod, ...]
    checks_completed: tuple[VerificationMethod, ...]
    directory_contact_confirmed: bool = Field(
        ...,
        description="Operator attested that callback numbers were sourced from Entra/HRIS, never the caller.",
    )
    verified_id_presentation_ref: str | None = None
    manager_callback_ref: str | None = None
    step_up_ref: str | None = None
    outcome: VerificationOutcome
    denial_reason: str | None = None
    prev_hash: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    entry_hash: str = Field(..., pattern=r"^[0-9a-f]{64}$")
```

---

## 4. Offline-First Synthetic Entra Tenant Fixture (`--demo`)

### 4.1 Fictional Tenant Specification

To allow immediate evaluation in under 30 seconds (target execution time under 2 seconds on standard hardware) with zero Azure credentials, the repository ships a deterministic offline synthetic tenant fixture under `fixtures/demo_tenant/`:

- **Tenant Display Name**: `Severn Valley Logistics Ltd`
- **Tenant ID**: `11111111-2222-4333-8444-555555555555`
- **Primary Domain**: `severnvalleylogistics.example` (RFC 2606 reserved TLD)
- **External Unverified Publisher Tenant**: `Cymru Cloud Widgets Ltd` (`99999999-8888-4777-8666-555555555555`)
- **Fixed Reference Timestamp (`as_of_date`)**: `2026-06-15T00:00:00Z`

All age, expiry, and inactivity thresholds are evaluated strictly against `metadata.as_of_date`, ensuring identical findings and scores regardless of when tests or demos run.

### 4.2 Fixture Files and Entity Counts

| File (`fixtures/demo_tenant/`) | Entity Type | Count | Purpose |
| --- | --- | --- | --- |
| `tenant_metadata.json` | `TenantMetadata` | 1 | Tenant identifiers, `as_of_date = 2026-06-15T00:00:00Z`, `source_mode = "demo"`. |
| `users.json` | `HumanUser` | 5 | 2 privileged admins, 1 sponsor/manager, 1 standard user, 1 disabled former admin. |
| `service_principals.json` | `ServicePrincipal` | 5 | Microsoft Graph API resource + 4 application SPs (including 1 healthy negative control). |
| `managed_identities.json` | `ManagedIdentity` | 2 | 1 over-privileged orphaned UserAssigned MI + 1 healthy SystemAssigned negative control. |
| `agent_blueprints.json` | `AgentBlueprint` | 4 | BluePhishing parent-linked blueprint, autonomous child agent, shadow triage agent, 1 healthy negative control. |
| `oauth2_permission_grants.json` | `OAuth2PermissionGrant` | 3 | 2 tenant-wide (`AllPrincipals`) sensitive grants + 1 scoped least-privilege grant. |
| `app_role_assignments.json` | `AppRoleAssignment` | 5 | 4 high-privilege Graph app roles + 1 read-only `User.Read.All` assignment. |
| `expected_findings.json` | Golden manifest | 18 findings | Reference output asserted by `tests/test_demo_golden.py`. |

### 4.3 Deterministic Fixture Entities & Trigger Matrix

#### Human Users (`users.json`)

| Object ID | UPN | Display Name | Enabled | Privileged Roles | Role in Fixture |
| --- | --- | --- | --- | --- | --- |
| `10000000-0000-4000-8000-000000000001` | `admin.ops@severnvalleylogistics.example` | Operations Global Admin | Yes | Global Administrator | High-value admin target for attack-path impact and Stage 2 privileged reset tier. |
| `10000000-0000-4000-8000-000000000002` | `admin.security@severnvalleylogistics.example` | Security Administrator | Yes | Security Administrator | Active owner of healthy NHIs and Parent Automation Hub SP. |
| `10000000-0000-4000-8000-000000000003` | `manager.finance@severnvalleylogistics.example` | Finance Operations Manager | Yes | None | Active owner/sponsor of Invoice Triage Blueprint and SaaS connector; manager callback target. |
| `10000000-0000-4000-8000-000000000004` | `analyst.ops@severnvalleylogistics.example` | Operations Analyst | Yes | None | Standard user; single-principal consent target for healthy FAQ agent; Stage 2 standard tier. |
| `10000000-0000-4000-8000-000000000005` | `former.admin@severnvalleylogistics.example` | Former IT Administrator | **No** | None | Disabled sole owner of `Legacy ERP Directory Sync`, exercising orphaned-by-disabled-owner detection (`NHI-004`). |

#### Service Principals (`service_principals.json`)

| Object ID | App ID | Display Name | Key Attributes (as of `2026-06-15`) | Rules Triggered |
| --- | --- | --- | --- | --- |
| `20000000-0000-4000-8000-000000000001` | `00000003-0000-0000-c000-000000000000` | Microsoft Graph | Resource API (`tags=["ResourceApi"]`), verified, enabled. | None (target resource API) |
| `20000000-0000-4000-8000-000000000002` | `2a000000-0000-4000-8000-000000000002` | Parent Automation Hub SP | Verified, `AzureADMyOrg`, owner `u002`, active (`2026-06-14`), 183d cert (`2026-04-01` to `2026-10-01`). Holds Graph `RoleManagement.ReadWrite.Directory` and `Mail.ReadWrite`. | `NHI-003` (also acts as high-privilege bridge for BluePhishing chain) |
| `20000000-0000-4000-8000-000000000003` | `2a000000-0000-4000-8000-000000000003` | Cymru Cloud Widgets Connector | **Unverified** external publisher (`99999999-...`), `AzureADMultipleOrgs`, owner `u003`, active (`2026-06-10`), 180d secret expiring `2026-07-05` (20d left). Holds `AllPrincipals` OAuth grant: `Mail.ReadWrite Files.Read.All Directory.Read.All`. | `NHI-002`, `NHI-011`, `NHI-012` |
| `20000000-0000-4000-8000-000000000004` | `2a000000-0000-4000-8000-000000000004` | Legacy ERP Directory Sync | Verified, `AzureADMyOrg`, sole owner `u005` (**disabled**), last sign-in `2025-11-01` (226d stale). Credentials: expired secret (`2025-02-01` to `2026-02-01`) + active 1095d secret (`2024-06-01` to `2027-06-01`). Holds Graph `Directory.ReadWrite.All`. | `NHI-003`, `NHI-004`, `NHI-008`, `NHI-009`, `NHI-010` |
| `20000000-0000-4000-8000-000000000005` | `2a000000-0000-4000-8000-000000000005` | Verified HR Read-Only Sync | Verified, `AzureADMyOrg`, owner `u002`, active (`2026-06-14`), 183d cert (`2026-04-01` to `2026-10-01`). Holds `User.Read.All`. | **None (negative control)** |

#### Managed Identities (`managed_identities.json`)

| Object ID | App ID | Display Name | Type & Key Attributes | Rules Triggered |
| --- | --- | --- | --- | --- |
| `30000000-0000-4000-8000-000000000001` | `3a000000-0000-4000-8000-000000000001` | Data Warehouse Pipeline MI | `UserAssigned`, enabled, **zero owners**, active (`2026-06-14`). Holds Graph `Application.ReadWrite.All`. | `NHI-004`, `NHI-007` |
| `30000000-0000-4000-8000-000000000002` | `3a000000-0000-4000-8000-000000000002` | Key Vault Telemetry Reader MI | `SystemAssigned`, enabled, owner `u002`, active (`2026-06-14`). No Graph directory roles. | **None (negative control)** |

#### AI Agent Blueprints (`agent_blueprints.json`)

| Object ID | Blueprint ID | Display Name | Key Attributes (as of `2026-06-15`) | Rules Triggered |
| --- | --- | --- | --- | --- |
| `40000000-0000-4000-8000-000000000001` | `bp-invoice-001` | Invoice Triage Copilot Blueprint | Unverified, `parent_principal_id = sp-hub`, `child_agent_ids = [ag-procure]`, sponsor & owner `u003`, `autonomous_execution=False`, active (`2026-06-14`), 184d secret (`2026-03-01` to `2026-09-01`). Inherits Graph `RoleManagement.ReadWrite.Directory` & `Mail.ReadWrite` via `Parent Automation Hub SP` (**BluePhishing-style chain**). | `NHI-001` |
| `40000000-0000-4000-8000-000000000002` | `bp-procure-002` | Autonomous Procurement Agent | Unverified, `delegated_from_blueprint_id = ag-invoice-bp`, **zero sponsors & zero owners**, `autonomous_execution=True`, active (`2026-06-13`), 730d secret (`2025-01-01` to `2027-01-01`). 3-hop chain (`ag-procure -> ag-invoice-bp -> sp-hub -> Microsoft Graph`). | `NHI-001`, `NHI-005`, `NHI-006`, `NHI-008` |
| `40000000-0000-4000-8000-000000000003` | `bp-shadow-003` | Shadow Support Triage Agent | Unverified, no parent/blueprint link, sponsor & owner `u004`, `autonomous_execution=False`, last sign-in `2026-01-10` (156d stale), active 239d secret (`2026-01-05` to `2026-09-01`). Holds `AllPrincipals` OAuth grant: `Mail.Read Files.Read.All`. | `NHI-002`, `NHI-010` |
| `40000000-0000-4000-8000-000000000004` | `bp-faq-004` | Verified Policy FAQ Assistant | Verified, `TrustTier=Verified`, sponsor `u003`, owner `u002`, `autonomous_execution=False`, active (`2026-06-14`), 183d cert (`2026-04-01` to `2026-10-01`). Holds single-user (`u004`) grant `User.Read`. | **None (negative control)** |

#### Permissions Fixture Summary

- **`oauth2_permission_grants.json`**:
  - `50000000-0000-4000-8000-000000000001`: `Cymru Cloud Widgets Connector` -> `Microsoft Graph` (`AllPrincipals`, `Mail.ReadWrite Files.Read.All Directory.Read.All`)
  - `50000000-0000-4000-8000-000000000002`: `Shadow Support Triage Agent` -> `Microsoft Graph` (`AllPrincipals`, `Mail.Read Files.Read.All`)
  - `50000000-0000-4000-8000-000000000003`: `Verified Policy FAQ Assistant` -> `Microsoft Graph` (`Principal: u004`, `User.Read`)
- **`app_role_assignments.json`**:
  - `60000000-0000-4000-8000-000000000001`: `Parent Automation Hub SP` -> `Microsoft Graph` (`RoleManagement.ReadWrite.Directory`)
  - `60000000-0000-4000-8000-000000000002`: `Parent Automation Hub SP` -> `Microsoft Graph` (`Mail.ReadWrite`)
  - `60000000-0000-4000-8000-000000000003`: `Legacy ERP Directory Sync` -> `Microsoft Graph` (`Directory.ReadWrite.All`)
  - `60000000-0000-4000-8000-000000000004`: `Verified HR Read-Only Sync` -> `Microsoft Graph` (`User.Read.All`)
  - `60000000-0000-4000-8000-000000000005`: `Data Warehouse Pipeline MI` -> `Microsoft Graph` (`Application.ReadWrite.All`)

### 4.4 Golden Expected-Findings Manifest (`expected_findings.json`)

The regression suite validates that `entra-ai-audit --demo` matches `fixtures/demo_tenant/expected_findings.json`:

```json
{
  "tenant_id": "11111111-2222-4333-8444-555555555555",
  "as_of_date": "2026-06-15T00:00:00Z",
  "expected_risk_score": 98,
  "expected_grade": "F",
  "expected_total_findings": 18,
  "severity_counts": {
    "CRITICAL": 6,
    "HIGH": 5,
    "MEDIUM": 6,
    "LOW": 1
  },
  "category_scores": {
    "Agent & Delegation Escalation": 35,
    "Privilege & OAuth Consent": 30,
    "Lifecycle & Ownership": 20,
    "Credential Hygiene": 13
  },
  "expected_rule_subject_pairs": [
    ["NHI-001", "40000000-0000-4000-8000-000000000001"],
    ["NHI-001", "40000000-0000-4000-8000-000000000002"],
    ["NHI-002", "20000000-0000-4000-8000-000000000003"],
    ["NHI-002", "40000000-0000-4000-8000-000000000003"],
    ["NHI-003", "20000000-0000-4000-8000-000000000002"],
    ["NHI-003", "20000000-0000-4000-8000-000000000004"],
    ["NHI-004", "20000000-0000-4000-8000-000000000004"],
    ["NHI-004", "30000000-0000-4000-8000-000000000001"],
    ["NHI-005", "40000000-0000-4000-8000-000000000002"],
    ["NHI-006", "40000000-0000-4000-8000-000000000002"],
    ["NHI-007", "30000000-0000-4000-8000-000000000001"],
    ["NHI-008", "20000000-0000-4000-8000-000000000004"],
    ["NHI-008", "40000000-0000-4000-8000-000000000002"],
    ["NHI-009", "20000000-0000-4000-8000-000000000004"],
    ["NHI-010", "20000000-0000-4000-8000-000000000004"],
    ["NHI-010", "40000000-0000-4000-8000-000000000003"],
    ["NHI-011", "20000000-0000-4000-8000-000000000003"],
    ["NHI-012", "20000000-0000-4000-8000-000000000003"]
  ],
  "zero_finding_controls": [
    "20000000-0000-4000-8000-000000000005",
    "30000000-0000-4000-8000-000000000002",
    "40000000-0000-4000-8000-000000000004"
  ]
}
```

---

## 5. Optional Read-Only Microsoft Graph Ingestion Mode

Live ingestion is packaged as an optional extra (`pip install "entra-ai-identity-auditor[graph]"`) and implemented in Stage 3 so the core offline CLI stays lightweight with zero cloud SDK overhead.

### 5.1 Strict Least-Privilege Read-Only Permissions

The Graph client strictly requests and uses the following four read-only permissions:

| Microsoft Graph Permission | Type (Delegated or App) | Exact Purpose |
| --- | --- | --- |
| `Application.Read.All` | Delegated or Application | Read service principals, applications, credentials metadata (never secret values), owners, and app role assignments. |
| `Directory.Read.All` | Delegated or Application | Read tenant metadata, human users, directory role memberships, managed identity service principals, and agent identity directory objects. |
| `AuditLog.Read.All` | Delegated or Application | Read sign-in activity timestamps (`signInActivity`) to evaluate NHI staleness (`NHI-010`). |
| `DelegatedPermissionGrant.Read.All` | Delegated or Application | Read `oauth2PermissionGrants` to evaluate `AllPrincipals` sensitive OAuth consent (`NHI-002`). |

**Read-only safety guardrail (`--strict-readonly`, enabled by default)**: Before issuing data queries, the client decodes the JWT access token's `scp` or `roles` claims locally (without logging the token). If any write scope or role (`*.ReadWrite.*`, `*.Manage*`, `RoleManagement.*`) is present on the token, the CLI warns and aborts with exit code `4` unless `--allow-broad-token` is explicitly passed.

### 5.2 Graph REST Endpoints (v1.0 & Beta)

Official Microsoft Graph API documentation: https://learn.microsoft.com/en-us/graph/api/overview

| Logical Dataset | Graph Endpoint | API Version | Notes & Fallback Behaviour |
| --- | --- | --- | --- |
| Tenant metadata | `GET /organization?$select=id,displayName,verifiedDomains` | `v1.0` | Extracts `tenant_id`, `tenant_display_name`, primary domain. |
| Users & sign-in activity | `GET /users?$select=id,userPrincipalName,displayName,accountEnabled,department,signInActivity&$top=999` | `v1.0` | Falls back without `signInActivity` if tenant lacks Entra ID P1/P2 audit licence (records warning). |
| Privileged role members | `GET /directoryRoles?$expand=members($select=id)` | `v1.0` | Populates `HumanUser.is_privileged` and `directory_roles`. |
| Service principals & MIs | `GET /servicePrincipals?$select=id,appId,displayName,servicePrincipalType,accountEnabled,verifiedPublisher,appOwnerOrganizationId,tags,passwordCredentials,keyCredentials,signInAudience,createdDateTime&$expand=owners($select=id)&$top=999` | `v1.0` | Separates `servicePrincipalType == "ManagedIdentity"` into `ManagedIdentity` records. |
| Application credentials | `GET /applications?$select=id,appId,passwordCredentials,keyCredentials,signInAudience&$top=999` | `v1.0` | Merges app-registration credentials onto matching local service principals. |
| OAuth2 permission grants | `GET /oauth2PermissionGrants?$top=999` | `v1.0` | Maps directly to `OAuth2PermissionGrant`. |
| App role assignments | `GET /servicePrincipals/{id}/appRoleAssignments?$top=999` | `v1.0` | Resolves `appRoleId` against the target resource SP's `appRoles` catalogue. |
| Service principal sign-ins | `GET /reports/servicePrincipalSignInActivities?$top=999` | `beta` | Populates `last_sign_in_date_time`; degrades gracefully on HTTP 403/404 with warning. |
| Entra Agent ID / Blueprints | `GET /servicePrincipals?$filter=isof('microsoft.graph.agentIdentity')` / agent blueprint preview endpoints | `beta` | Microsoft Entra Agent ID Graph schemas remain evolving preview APIs (**verify exact beta OData path against published Microsoft Graph beta documentation at Stage 3 build time**). Returns empty list cleanly with an informational notice if unsupported by the tenant. |

### 5.3 Pagination, Rate-Limit Backoff & Authentication

1. **OData Pagination**: Every list request follows `@odata.nextLink` iteratively until exhausted, enforcing a configurable safety cap (`--max-pages`, default `500`) to prevent runaway loops.
2. **Rate-Limit Backoff**: On HTTP `429` (Too Many Requests), `503`, or `504`:
   - Respect the `Retry-After` response header (seconds) when present, clamped to `[1, 120]` seconds.
   - Otherwise apply capped exponential backoff (`base = 2s`, `factor = 2`, `max = 60s`) with deterministic-seedable jitter, up to `5` retries per request.
3. **Authentication via `msal`**:
   - `--auth-mode device-code` (default for interactive CLI sessions): `msal.PublicClientApplication.initiate_device_flow()`.
   - `--auth-mode interactive`: `msal.PublicClientApplication.acquire_token_interactive()` for local workstation browser sign-in.
   - `--auth-mode client-credentials`: `msal.ConfidentialClientApplication` using a client certificate thumbprint + private key path (`--cert-path`) or environment variable secret (`ENTRA_AUDIT_CLIENT_SECRET`), never passed as a raw CLI flag to avoid shell history leakage.
4. **Local Snapshot Export (`--snapshot-out <dir>`)**: Writes normalised `TenantSnapshot` JSON files matching the exact layout of `fixtures/demo_tenant/`, recording the UTC collection timestamp as `as_of_date`. Subsequent offline re-audits run via `entra-ai-audit scan --input <dir>` without re-authenticating to Microsoft Graph.

---

## 6. AI Agent & Non-Human Identity (NHI) Threat Detection Engine

### 6.1 Sensitive Permission Catalogue (`src/entra_ai_audit/engine/catalogue.py`)

Rules classify Microsoft Graph application roles and delegated scopes into two explicit risk tiers:

| Tier | Classification | Included Permissions / Scopes |
| --- | --- | --- |
| **Tier 0** | Critical (Tenant Takeover / Full Data Control) | `RoleManagement.ReadWrite.Directory`, `AppRoleAssignment.ReadWrite.All`, `Application.ReadWrite.All`, `Directory.ReadWrite.All`, `User.ReadWrite.All`, `Group.ReadWrite.All`, `Mail.ReadWrite`, `Mail.Send`, `Files.ReadWrite.All`, `Sites.FullControl.All`, `Policy.ReadWrite.ConditionalAccess`, `DelegatedPermissionGrant.ReadWrite.All`, `ServicePrincipalEndpoint.ReadWrite.All` |
| **Tier 1** | High (Broad Sensitive Data Exposure / Reconnaissance) | `Mail.Read`, `Files.Read.All`, `Sites.Read.All`, `Directory.Read.All`, `AuditLog.Read.All`, `Chat.Read.All`, `ChannelMessage.Read.All`, `UserAuthenticationMethod.ReadWrite.All` |

### 6.2 Complete Deterministic Rule Catalogue (`NHI-001` through `NHI-012`)

| Rule ID | Title | Severity | Risk Category | Exact Trigger Logic (Deterministic) | Evidence Fields | Remediation ID |
| --- | --- | --- | --- | --- | --- | --- |
| `NHI-001` | Transitive / Inherited High-Privilege Escalation Chain | `CRITICAL` | Agent & Delegation Escalation | An `AgentBlueprint` (or low-trust/unverified `ServicePrincipal`) reaches a **Tier 0** permission on a resource API via 1 or more delegation/parent edges (`DELEGATES_TO_PARENT` or `DERIVES_FROM_BLUEPRINT`) followed by a `HAS_APP_ROLE` or `AllPrincipals` `HAS_OAUTH_GRANT` edge (total hop count >= 2). Models Proofpoint "BluePhishing"-style inherited escalation. | `hop_count`, `entry_trust_tier`, `bridge_principal_ids`, `reached_permissions`, `attack_path` | `REM-001` |
| `NHI-002` | Unverified Publisher with Tenant-Wide Sensitive OAuth Consent | `CRITICAL` | Privilege & OAuth Consent | An `OAuth2PermissionGrant` with `consent_type == AllPrincipals` where the client (`ServicePrincipal` with `verified_publisher == False` or `AgentBlueprint` with `publisher_verified == False`) holds at least one **Tier 0** or **Tier 1** scope. | `grant_id`, `client_id`, `matched_scopes`, `resource_id`, `app_owner_organization_id` | `REM-002` |
| `NHI-003` | Direct Over-Privileged Application Permission on NHI | `CRITICAL` | Privilege & OAuth Consent | An enabled `ServicePrincipal` (excluding `ResourceApi` tagged SPs) or `AgentBlueprint` holds one or more direct `AppRoleAssignment` records whose `app_role_value` is in **Tier 0**. One consolidated finding per subject listing all matched Tier 0 roles. | `assignment_ids`, `tier0_roles`, `resource_id` | `REM-003` |
| `NHI-004` | Orphaned High-Privilege Non-Human Identity | `HIGH` | Lifecycle & Ownership | An enabled `ServicePrincipal` (excluding `ResourceApi`) or `ManagedIdentity` has **zero active human owners** (`owner_ids` is empty, OR none of its `owner_ids` resolve to a `HumanUser` with `account_enabled == True`) AND holds at least one direct **Tier 0** or **Tier 1** `AppRoleAssignment` or `AllPrincipals` `OAuth2PermissionGrant`. | `listed_owner_ids`, `disabled_owner_ids`, `privileged_permissions` | `REM-004` |
| `NHI-005` | Autonomous AI Agent Without Human Sponsor or Owner | `HIGH` | Agent & Delegation Escalation | An enabled `AgentBlueprint` with `autonomous_execution == True` where either (a) no `sponsor_user_ids` resolve to an active `HumanUser`, OR (b) no `owner_ids` resolve to an active `HumanUser`. | `blueprint_id`, `autonomous_execution`, `active_sponsors`, `active_owners` | `REM-005` |
| `NHI-006` | Multi-Hop Agent Blueprint Delegation Sprawl | `HIGH` | Agent & Delegation Escalation | An `AgentBlueprint` has a delegation chain (`DERIVES_FROM_BLUEPRINT` and/or `DELEGATES_TO_PARENT`) of **depth >= 2** delegation hops before reaching a terminal execution principal (e.g. `ChildAgent -> ParentBlueprint -> ParentSP`), obscuring accountability and consent boundaries. | `delegation_depth`, `delegation_chain`, `terminal_principal_id` | `REM-006` |
| `NHI-007` | Managed Identity with Excessive Entra / Graph Privileges | `HIGH` | Privilege & OAuth Consent | An enabled `ManagedIdentity` holds one or more direct `AppRoleAssignment` records in **Tier 0** against Microsoft Graph or Entra directory APIs. (Separated cleanly from `NHI-003` to avoid double-scoring.) | `identity_type`, `azure_resource_id`, `assignment_ids`, `tier0_roles` | `REM-007` |
| `NHI-008` | Long-Lived Active Client Secret or Certificate | `MEDIUM` | Credential Hygiene | An enabled `ServicePrincipal` or `AgentBlueprint` has at least one **non-expired** (`not cred.is_expired(as_of)`) credential where `cred.lifetime_days > 365`, OR (`cred.credential_type == Secret` and `cred.age_days(as_of) > 180`). One finding per subject aggregating offending `key_id`s. | `credential_ids`, `max_lifetime_days`, `max_age_days`, `credential_types` | `REM-008` |
| `NHI-009` | Expired Credential Retained on Active NHI | `MEDIUM` | Credential Hygiene | An enabled `ServicePrincipal` or `AgentBlueprint` retains one or more credentials where `cred.is_expired(as_of) == True`, indicating incomplete rotation hygiene. | `expired_credential_ids`, `earliest_expiry_utc` | `REM-009` |
| `NHI-010` | Stale / Inactive NHI with Active Credentials & Permissions | `MEDIUM` | Lifecycle & Ownership | An enabled `ServicePrincipal` (non-`ResourceApi`) or `AgentBlueprint` whose `last_sign_in_date_time` is at least **90 days** before `as_of_date` (or `None` when `created_date_time` is >= 90 days old) AND has at least one non-expired credential AND at least one active `AppRoleAssignment` or `OAuth2PermissionGrant`. | `last_sign_in_date_time`, `days_inactive`, `active_credential_count`, `permission_count` | `REM-010` |
| `NHI-011` | Multi-Tenant Unverified Application with Sensitive Scopes | `MEDIUM` | Privilege & OAuth Consent | An enabled `ServicePrincipal` (non-`ResourceApi`) with `sign_in_audience in {"AzureADMultipleOrgs", "AzureADandPersonalMicrosoftAccount"}`, `verified_publisher == False`, and at least one **Tier 0** or **Tier 1** delegated scope or app role. | `sign_in_audience`, `app_owner_organization_id`, `matched_permissions` | `REM-011` |
| `NHI-012` | Active Credential Expiring Within 30 Days | `LOW` | Credential Hygiene | An enabled `ServicePrincipal` or `AgentBlueprint` has one or more credentials where `0 <= cred.days_until_expiry(as_of) <= 30`, posing operational outage or emergency ad-hoc secret-sprawl risk. | `expiring_credential_ids`, `min_days_remaining`, `expiry_dates_utc` | `REM-012` |

### 6.3 Graph Traversal Algorithm for Transitive Permission Sprawl (`src/entra_ai_audit/engine/traversal.py`)

`graph_builder.py` constructs a deterministic adjacency list `dict[str, list[PermissionEdge]]` sorted by `(edge.target_id, edge.edge_type, edge.permission, edge.evidence_ref)`:

- For each `AgentBlueprint`:
  - If `delegated_from_blueprint_id` is set: add `DERIVES_FROM_BLUEPRINT` edge `agent -> parent_blueprint`.
  - If `parent_principal_id` is set: add `DELEGATES_TO_PARENT` edge `agent -> parent_sp`.
- For each `AppRoleAssignment`:
  - Add `HAS_APP_ROLE` edge `principal -> resource` with `is_privileged = app_role_value in TIER0_PERMISSIONS`.
- For each `OAuth2PermissionGrant`:
  - For each scope in `grant.scopes`: add `HAS_OAUTH_GRANT` edge `client -> resource` with `is_privileged = (consent_type == AllPrincipals and scope in TIER0_PERMISSIONS)`.

**Bounded Path-Aware BFS Pseudocode (with cycle detection & max depth = 5)**:

```python
from collections import deque

DELEGATION_EDGES = {EdgeType.DERIVES_FROM_BLUEPRINT, EdgeType.DELEGATES_TO_PARENT}
TERMINAL_PRIV_EDGES = {EdgeType.HAS_APP_ROLE, EdgeType.HAS_OAUTH_GRANT}


def find_transitive_escalation_paths(
    start_id: str,
    adjacency: dict[str, list[PermissionEdge]],
    max_depth: int = 5,
) -> list[tuple[PermissionEdge, ...]]:
    """
    Finds all shortest cycle-free escalation paths starting at `start_id`
    that traverse >= 1 delegation edge and terminate at a Tier 0 privileged edge.
    Deterministic due to pre-sorted adjacency lists.
    """
    discovered: list[tuple[PermissionEdge, ...]] = []
    # Queue tuples: (current_node_id, edge_path_so_far, visited_nodes_in_path)
    queue: deque[tuple[str, tuple[PermissionEdge, ...], frozenset[str]]] = deque(
        [(start_id, (), frozenset({start_id}))]
    )

    while queue:
        current_id, path, visited = queue.popleft()
        if len(path) >= max_depth:
            continue

        for edge in adjacency.get(current_id, ()):
            # Cycle prevention: never revisit a node already in the current path
            if edge.target_id in visited:
                continue

            next_path = path + (edge,)

            if edge.edge_type in DELEGATION_EDGES:
                queue.append((edge.target_id, next_path, visited | {edge.target_id}))
            elif edge.edge_type in TERMINAL_PRIV_EDGES and edge.is_privileged:
                # Only record transitive chains (at least one delegation hop before permission edge)
                delegation_hops = sum(1 for e in path if e.edge_type in DELEGATION_EDGES)
                if delegation_hops >= 1:
                    discovered.append(next_path)

    return discovered
```

**Complexity & Safety Guarantees**:
- Cycle detection (`edge.target_id in visited`) guarantees termination on cyclic delegations (`A -> B -> A` or self-loops `A -> A`).
- `max_depth = 5` bounds worst-case fan-out even in dense enterprise graphs.
- Pre-sorted adjacency lists guarantee deterministic ordering of discovered paths across Python runs and operating systems.

### 6.4 Deduplication Rules & Stable Finding IDs

1. **Per-Rule Consolidation**:
   - `NHI-001` consolidates all escalation paths for a single `(rule_id, subject_id)` into one finding containing the sorted list of unique reached Tier 0 permissions and the canonical shortest path per target resource (preventing finding explosion when a parent SP holds 10 roles).
   - `NHI-002`, `NHI-003`, `NHI-007`, `NHI-008`, `NHI-009`, `NHI-012` produce at most **one finding per `(rule_id, subject_id)`**, listing all offending grant IDs, role values, or credential key IDs in `evidence`.
   - `NHI-004`, `NHI-005`, `NHI-006`, `NHI-010`, `NHI-011` naturally emit at most one finding per `(rule_id, subject_id)`.
2. **Deterministic Stable `finding_id`**:
   ```python
   import hashlib


   def make_finding_id(rule_id: str, subject_id: str, discriminator: str = "") -> str:
       raw = f"{rule_id}|{subject_id}|{discriminator}".encode("utf-8")
       digest = hashlib.sha256(raw).hexdigest()[:12]
       return f"FND-{rule_id}-{digest}"
   ```
   This allows CI pipelines, issue trackers, and diff workflows to track findings reliably across repeated scans.
3. **Canonical Output Ordering**: Findings are sorted by `(severity_rank, rule_id, subject_id, finding_id)` where `CRITICAL=0, HIGH=1, MEDIUM=2, LOW=3`.

---

## 7. Attack-Path & Governance Control Mapping + Report Layout

### 7.1 Governance & Standards Control Mapping Table

> **Standards Note**: All control mappings live in `src/entra_ai_audit/mappings.py` (with a thin re-export in `src/entra_ai_audit/mapping/frameworks.py`). **OWASP Top 10 for Agentic Applications for 2026** (published 9 December 2025) and **UK Cyber Essentials** (NCSC Requirements for IT Infrastructure v3.3 and IASME Danzell question set, effective 27 April 2026; cloud services including Microsoft 365, Entra ID, and SaaS cannot be excluded from scope; MFA is mandatory on all cloud services with automatic fail if missing under Danzell A7.14 to A7.17; passwordless FIDO2 and security keys are recognised under User access control) use verified published titles. The **NIST NCCoE "Software and AI Agent Identity and Authorization"** practice guide is not yet published (Concept Paper February 2026; Summary of Comments September 2026), so findings map strictly to its four thematic capability areas citing `NIST NCCoE AI Agent Identity Concept Paper (Feb 2026)` without numbered practice-guide control IDs.

| Rule ID | OWASP Top 10 for Agentic Applications for 2026 | NIST NCCoE AI Agent Identity Concept Paper (Feb 2026) | UK Cyber Essentials (v3.3 / Danzell) |
| --- | --- | --- | --- |
| `NHI-001` | `ASI03`: Identity and Privilege Abuse; `ASI08`: Cascading Failures | Scoped Authorization & Delegation | User access control |
| `NHI-002` | `ASI04`: Agentic Supply Chain Vulnerabilities; `ASI03`: Identity and Privilege Abuse | Scoped Authorization & Delegation | User access control; Secure configuration |
| `NHI-003` | `ASI03`: Identity and Privilege Abuse; `ASI02`: Tool Misuse and Exploitation | Scoped Authorization & Delegation | User access control |
| `NHI-004` | `ASI03`: Identity and Privilege Abuse; `ASI10`: Rogue Agents | Agent Identification & Lifecycle | User access control |
| `NHI-005` | `ASI09`: Human-Agent Trust Exploitation; `ASI10`: Rogue Agents | Auditability & Human Oversight | User access control |
| `NHI-006` | `ASI08`: Cascading Failures; `ASI07`: Insecure Inter-Agent Communication | Scoped Authorization & Delegation; Auditability & Human Oversight | Secure configuration; User access control |
| `NHI-007` | `ASI03`: Identity and Privilege Abuse; `ASI02`: Tool Misuse and Exploitation | Scoped Authorization & Delegation | User access control |
| `NHI-008` | `ASI03`: Identity and Privilege Abuse | Authentication & Credential Hygiene | Secure configuration |
| `NHI-009` | `ASI03`: Identity and Privilege Abuse | Authentication & Credential Hygiene | Secure configuration |
| `NHI-010` | `ASI10`: Rogue Agents; `ASI03`: Identity and Privilege Abuse | Agent Identification & Lifecycle | User access control |
| `NHI-011` | `ASI04`: Agentic Supply Chain Vulnerabilities | Agent Identification & Lifecycle; Scoped Authorization & Delegation | Secure configuration |
| `NHI-012` | `ASI08`: Cascading Failures | Authentication & Credential Hygiene | Secure configuration |

### 7.2 Transparent Deterministic Tenant Risk Score (0-100)

The risk score represents **residual identity exposure** on a `0` (lowest risk) to `100` (critical exposure) scale, built from capped category sub-scores so a single noisy rule cannot distort the entire tenant rating:

1. **Per-finding severity weights**:
   - `CRITICAL` = `18` points
   - `HIGH` = `10` points
   - `MEDIUM` = `4` points
   - `LOW` = `1` point
2. **Category caps (sum = 100)**:
   - `Agent & Delegation Escalation` (`NHI-001`, `NHI-005`, `NHI-006`): cap **`35`**
   - `Privilege & OAuth Consent` (`NHI-002`, `NHI-003`, `NHI-007`, `NHI-011`): cap **`30`**
   - `Lifecycle & Ownership` (`NHI-004`, `NHI-010`): cap **`20`**
   - `Credential Hygiene` (`NHI-008`, `NHI-009`, `NHI-012`): cap **`15`**
3. **Formula**:
   ```python
   category_score[cat] = min(
       CATEGORY_CAP[cat], sum(SEVERITY_WEIGHT[f.severity] for f in findings_in[cat])
   )
   tenant_risk_score = sum(category_score.values())  # Integer in [0, 100]
   ```
4. **Grade Bands**:

| Risk Score Range | Grade | Posture Rating | Recommended Action Window |
| --- | --- | --- | --- |
| `0 - 15` | `A` | Low Risk | Maintain routine monthly reviews and credential rotation. |
| `16 - 35` | `B` | Moderate Risk | Schedule remediation within standard 30-day sprint cycle. |
| `36 - 60` | `C` | Elevated Risk | Prioritise high-severity NHI and consent remediation within 14 days. |
| `61 - 80` | `D` | High Risk | Immediate IAM review; revoke risky consents and orphan privileges within 7 days. |
| `81 - 100` | `F` | Critical Risk | Urgent containment; break transitive agent escalation chains immediately. |

5. **Worked Example on Demo Tenant (`Severn Valley Logistics Ltd`)**:
   - `Agent & Delegation Escalation`: `NHI-001` (2 x 18) + `NHI-005` (10) + `NHI-006` (10) = 56 -> capped at **`35 / 35`**.
   - `Privilege & OAuth Consent`: `NHI-002` (2 x 18) + `NHI-003` (2 x 18) + `NHI-007` (10) + `NHI-011` (4) = 86 -> capped at **`30 / 30`**.
   - `Lifecycle & Ownership`: `NHI-004` (2 x 10) + `NHI-010` (2 x 4) = 28 -> capped at **`20 / 20`**.
   - `Credential Hygiene`: `NHI-008` (2 x 4) + `NHI-009` (4) + `NHI-012` (1) = **`13 / 15`** (uncapped).
   - **Total Demo Risk Score**: `35 + 30 + 20 + 13 = 98 / 100` (**Grade F - Critical Risk**).
   - If all Critical and High findings are remediated, the residual score drops to `13 / 100` (Grade A - Low Risk).

### 7.3 Single-File HTML Executive Evidence Report Specification

The HTML output (`executive-report.html`) is designed for CISO briefings, board packs, Cyber Essentials assessors, and offline archiving.

#### Strict CSP & Zero-Script Interactivity

- Mandatory header in `<head>`:
  ```html
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:;">
  ```
- **Zero `<script>` elements**, zero inline `on*` event attributes, zero remote `<link>` or `@import` directives.
- **How severity filter chips work without JavaScript**:
  The findings section renders five visually hidden `<input type="radio" name="sev-filter">` controls (`#sev-all` checked by default, `#sev-critical`, `#sev-high`, `#sev-medium`, `#sev-low`) directly ahead of the `.filter-bar` labels and `.findings-container`. Pure CSS general sibling combinators (`~`) style the active chip and hide non-matching cards:
  ```css
  .sev-radio { position: absolute; opacity: 0; pointer-events: none; }
  #sev-all:checked ~ .filter-bar label[for="sev-all"],
  #sev-critical:checked ~ .filter-bar label[for="sev-critical"],
  #sev-high:checked ~ .filter-bar label[for="sev-high"],
  #sev-medium:checked ~ .filter-bar label[for="sev-medium"],
  #sev-low:checked ~ .filter-bar label[for="sev-low"] {
    outline: 2px solid var(--accent);
    font-weight: 700;
  }
  #sev-critical:checked ~ .findings-list .finding-card:not([data-severity="CRITICAL"]),
  #sev-high:checked ~ .findings-list .finding-card:not([data-severity="HIGH"]),
  #sev-medium:checked ~ .findings-list .finding-card:not([data-severity="MEDIUM"]),
  #sev-low:checked ~ .findings-list .finding-card:not([data-severity="LOW"]) {
    display: none;
  }
  ```
- **Progressive disclosure without JavaScript**: Each finding card uses native `<details>` and `<summary>` elements to expand JSON evidence, attack-path hops, framework mappings, and Stage 3 remediation IDs.
- **Dark/Light & Print Styling**:
  - CSS custom properties (`--bg`, `--surface`, `--text`, `--border`, `--sev-critical`, etc.) default to a crisp light palette and automatically adapt via `@media (prefers-color-scheme: dark)`.
  - `@media print` forces high-contrast white background / dark text, hides the interactive filter bar, shows all findings regardless of radio state, forces `<details>` open visuals where supported, and sets `break-inside: avoid` on summary and finding cards.

#### Report Sections (Top to Bottom)

1. **Header & Audit Provenance Banner**: Tenant display name, tenant ID, primary domain, `as_of_date`, source mode (`demo` / `offline_snapshot` / `microsoft_graph`), tool version, and generated timestamp.
2. **Executive Summary Strip (4 Cards)**:
   - Inline SVG semicircular Risk Score Gauge (`0-100`, Grade A-F colour badge).
   - Severity Breakdown pills (`Critical`, `High`, `Medium`, `Low`).
   - Category Exposure horizontal bar chart (pure HTML/CSS width percentages against each category cap).
   - Tenant Identity Inventory counts (Users, Service Principals, Managed Identities, AI Agent Blueprints, Grants, App Roles).
3. **Inline SVG Attack-Path & Blast-Radius Graph (`svg_graph.py`)**:
   - Deterministic 3-column layered layout (left to right):
     - **Column 0 (Entry Points)**: AI Agent Blueprints and Unverified External Apps.
     - **Column 1 (Delegation Bridges & Workloads)**: Parent Service Principals and Managed Identities.
     - **Column 2 (High-Privilege Targets)**: Microsoft Graph Tier 0 / Tier 1 Roles & `AllPrincipals` Scopes.
   - Colour-coded node pills (`#b91c1c` Critical, `#c2410c` High, `#1d4ed8` Bridge, `#334155` Resource API), quadratic Bezier arrows with `<marker>` arrowheads, edge labels (`DERIVES_FROM`, `DELEGATES_TO`, `RoleManagement.ReadWrite.Directory`), legend box, and accessible `<title>`/`<desc>` tags.
   - Falls back cleanly to an inline SVG "No transitive escalation paths detected" banner when a clean tenant is scanned.
4. **Findings Explorer**: CSS-only severity filter chips + sortable-by-severity findings cards displaying rule ID, severity badge, subject, concise executive summary, attack-path breadcrumb, expandable evidence block, control tags, and remediation ID.
5. **Governance & Compliance Mapping Matrix**: Matrix table mapping triggered findings to OWASP Agentic Top 10 (2026), NIST NCCoE AI Agent Identity, and UK Cyber Essentials, preserving the `verify against published source` transparency footnote.
6. **Remediation Priority Roadmap**: Grouped quick-wins vs urgent containment table referencing Stage 3 `REM-001`..`REM-012` scripts.

### 7.4 Markdown Evidence Report (`audit-report.md`)

Designed to paste directly into GitHub Issues, Pull Requests, or IT service-management tickets:

- Header metadata block and Risk Score summary table.
- Category score breakdown table.
- Mermaid `flowchart LR` attack-path diagram (for GitHub/GitLab native rendering) alongside a plain-text path list.
- Findings grouped by severity using collapsible `<details><summary>` Markdown blocks containing evidence and remediation references.
- Compliance mapping matrix table with the standards verification disclaimer.

---

## 8. CLI Command Design & UX

The CLI entrypoint is `entra-ai-audit` (also runnable as `python -m entra_ai_audit`).

### 8.1 Command Reference & Flags

| Command | Required / Key Flags | Defaults | Stage | Purpose |
| --- | --- | --- | --- | --- |
| `entra-ai-audit --demo` | `[--out <dir>] [--format html,md,json] [--fail-on <sev>]` | `--out ./audit-output/demo`, `--format html,md,json`, `--fail-on none` | Stage 1 | Runs the bundled `Severn Valley Logistics Ltd` offline fixture and writes all reports. |
| `entra-ai-audit scan` (offline) | `--input <dir_or_json> [--out <dir>] [--format html,md,json] [--fail-on low\|medium\|high\|critical\|none] [--as-of <iso8601>]` | `--out ./audit-output`, `--format html,md,json`, `--fail-on none` | Stage 1 | Audits a local `TenantSnapshot` directory or single JSON file completely offline. |
| `entra-ai-audit scan --graph` | `--graph --tenant-id <guid> [--client-id <guid>] [--auth-mode device-code\|interactive\|client-credentials] [--cert-path <pem>] [--snapshot-out <dir>] [--out <dir>] [--format ...] [--strict-readonly/--allow-broad-token]` | `--auth-mode device-code`, `--strict-readonly` | Stage 3 | Read-only live Microsoft Graph collection, optional snapshot save, and immediate audit. |
| `entra-ai-audit reset-guard init` | `--log <path> [--policy <path>]` | `--log ./reset-audit.jsonl`, `--policy ./reset-policy.json` | Stage 2 | Initialises an empty hash-chained audit ledger metadata header/file and writes default UK SME policy tiers if absent. |
| `entra-ai-audit reset-guard verify` | `--log <path> --policy <path> --user <upn> --user-id <guid> --tier standard\|privileged --ticket <id> --operator <id> [--non-interactive ...]` | Interactive guided checklist | Stage 2 | Runs the deepfake-resistant out-of-band verification workflow and appends a hash-chained `APPROVED` or `DENIED` record. |
| `entra-ai-audit reset-guard audit-verify` | `--log <path>` | None | Stage 2 | Validates schema, sequence monotonicity, `prev_hash` linkage, and recomputed SHA-256 `entry_hash` across every line. |
| `entra-ai-audit remediate` | `--findings <json> --out <dir> [--dry-run/--include-execute-switch] [--rule <NHI-xxx>]` | `--dry-run` (`True`) | Stage 3 | Generates per-finding PowerShell 7 `-WhatIf` remediation scripts, pre-flight warnings, and rollback manifest. |

### 8.2 Exit Codes (CI/CD Contract)

| Exit Code | Meaning | Triggered By |
| --- | --- | --- |
| `0` | Success / Pass | Scan completed with no findings at or above `--fail-on`; `reset-guard verify` approved; `audit-verify` valid; `remediate` succeeded. |
| `1` | Operational / Validation Error | Missing input path, invalid JSON / Pydantic validation error, template error, unexpected runtime error. |
| `2` | Policy Threshold Breached / Denied | Findings exist at or above `--fail-on` severity threshold, OR `reset-guard verify` resulted in `DENIED`. |
| `3` | Audit Ledger Integrity Failure | `reset-guard audit-verify` detected tampering, broken `prev_hash`, invalid `entry_hash`, or sequence gap. |
| `4` | Graph Auth / Permission Guardrail Error | Missing `[graph]` extra, MSAL authentication failure, or write scopes present under `--strict-readonly`. |

### 8.3 Sample Terminal Output

#### `entra-ai-audit --demo`

```text
Entra AI Identity Threat Auditor v0.1.0 (offline demo mode)
Tenant  : Severn Valley Logistics Ltd (11111111-2222-4333-8444-555555555555)
As-of   : 2026-06-15T00:00:00Z
Entities: 5 users | 5 service principals | 2 managed identities | 4 AI agent blueprints

Tenant Risk Score: 98 / 100  [Grade F - Critical Risk]
  Agent & Delegation Escalation : 35 / 35
  Privilege & OAuth Consent     : 30 / 30
  Lifecycle & Ownership         : 20 / 20
  Credential Hygiene            : 13 / 15

Findings Summary (18 total): CRITICAL: 6 | HIGH: 5 | MEDIUM: 6 | LOW: 1

Top Attack Paths Detected:
  [NHI-001] Autonomous Procurement Agent -> Invoice Triage Copilot Blueprint
            -> Parent Automation Hub SP -> Microsoft Graph (RoleManagement.ReadWrite.Directory)
  [NHI-001] Invoice Triage Copilot Blueprint -> Parent Automation Hub SP
            -> Microsoft Graph (RoleManagement.ReadWrite.Directory, Mail.ReadWrite)

Reports written:
  HTML : ./audit-output/demo/executive-report.html (single-file, strict CSP)
  MD   : ./audit-output/demo/audit-report.md
  JSON : ./audit-output/demo/findings.json
```

#### `entra-ai-audit scan --input ./snapshots/severn --out ./reports --format html,md,json --fail-on high`

```text
Entra AI Identity Threat Auditor v0.1.0 (offline snapshot)
Loaded snapshot: ./snapshots/severn (Severn Valley Logistics Ltd, as-of 2026-06-15T00:00:00Z)
Tenant Risk Score: 98 / 100 [Grade F - Critical Risk]
Findings: CRITICAL: 6 | HIGH: 5 | MEDIUM: 6 | LOW: 1
Reports written to ./reports (html, md, json)
Policy gate triggered: 11 findings at or above threshold HIGH (exiting with code 2).
```

#### `entra-ai-audit scan --graph --tenant-id <id> --snapshot-out ./snapshots/live`

```text
Entra AI Identity Threat Auditor v0.1.0 (Microsoft Graph read-only mode)
Authenticating to tenant 11111111-2222-4333-8444-555555555555 via device-code flow...
Read-only token check: PASS (Application.Read.All, Directory.Read.All, AuditLog.Read.All, DelegatedPermissionGrant.Read.All)
Collected: 42 users | 28 service principals | 6 managed identities | 3 AI agent blueprints
Saved deterministic offline snapshot to ./snapshots/live
Tenant Risk Score: 54 / 100 [Grade C - Elevated Risk]
Reports written to ./audit-output (html, md, json)
```

#### `entra-ai-audit reset-guard init | verify | audit-verify`

```text
$ entra-ai-audit reset-guard init --log ./reset-audit.jsonl --policy ./reset-policy.json
Initialised reset-guard ledger: ./reset-audit.jsonl
Wrote default UK SME policy tiers: ./reset-policy.json

$ entra-ai-audit reset-guard verify --log ./reset-audit.jsonl --policy ./reset-policy.json \
    --user admin.ops@severnvalleylogistics.example \
    --user-id 10000000-0000-4000-8000-000000000001 \
    --tier privileged --ticket INC-2026-0412 --operator helpdesk.op01
Policy tier: PRIVILEGED (3 mandatory out-of-band checks)
[1/4] Confirm callback details sourced from Entra/HRIS (never caller) [y/N]: y
[2/4] Entra Verified ID presentation reference: vid-pres-9f3a2c11
[3/4] Independent peer-admin/manager callback reference: cb-secadmin-20260615-0912
[4/4] Step-up FIDO2 or out-of-band approval reference: oob-fido2-7741
Verification Outcome: APPROVED
Appended record #1 (entry_hash=8b4f19e2...c01a) to ./reset-audit.jsonl

$ entra-ai-audit reset-guard audit-verify --log ./reset-audit.jsonl
Ledger verified: ./reset-audit.jsonl
Records checked : 1 (sequence 1..1)
Hash chain      : VALID (genesis -> 8b4f19e2...c01a)
```

#### `entra-ai-audit remediate --findings ./audit-output/demo/findings.json --out ./remediation --dry-run`

```text
Entra AI Identity Threat Auditor v0.1.0 (remediation generator, DRY-RUN / -WhatIf mode)
Loaded 18 findings from ./audit-output/demo/findings.json
Generated 12 PowerShell 7 scripts in ./remediation (all default to -WhatIf):
  01_REM-001_Break-AgentDelegationChain.ps1
  02_REM-002_Revoke-UnverifiedOAuthGrants.ps1
  ...
  12_REM-012_Rotate-ExpiringCredentials.ps1
Manifest & rollback guide written to ./remediation/REMEDIATION_MANIFEST.md
```

---

## 9. Stage 2: Deepfake-Resistant Helpdesk Reset Guard

### 9.1 Threat Context: Countering 2026 Voice-Clone Social Engineering

Modern real-time voice cloning requires only seconds of public audio (webinars, voicemails, conference clips) to impersonate an executive or IT administrator on a service-desk call. Attackers exploit routine helpdesk workflows to obtain password resets, MFA device re-enrolment, or Temporary Access Passes (TAPs).

The `reset-guard` subcommand provides a structured, policy-enforced verification gate and tamper-evident audit trail that removes operator improvisation from high-risk account recovery.

### 9.2 Configurable Policy Tiers (`reset-policy.json`)

| Policy Tier | Applicable Accounts | Mandatory Out-of-Band Checks | Anti-Deepfake Guardrails |
| --- | --- | --- | --- |
| `standard` | Non-privileged employees and contractors | At least **2** checks: (1) Entra Verified ID presentation reference (`entra_verified_id`) **OR** out-of-band approval token (`out_of_band_token`), **AND** (2) Independent line-manager callback (`manager_callback`). | Operator must explicitly attest `directory_contact_confirmed = true` (callback number pulled from Entra ID / HRIS, never supplied by the caller). Voice recognition alone is never accepted as a factor. |
| `privileged` | Global Admins, Security Admins, Privileged Role Admins, Finance Signatories, AI Agent Blueprint Sponsors | All **3** mandatory checks: (1) Entra Verified ID presentation reference with FaceCheck/liveness (`entra_verified_id`), (2) Independent peer-admin or manager callback (`peer_admin_callback` / `manager_callback`), AND (3) Step-up hardware/FIDO2 verification or short-lived out-of-band approval token (`fido2_step_up` or `out_of_band_token`). | Mandatory `directory_contact_confirmed = true`; any missing or failed check forces `outcome = DENIED` (exit code `2`) and still appends the denial to `reset-audit.jsonl` so failed social-engineering attempts are preserved for SOC triage. |

Example `reset-policy.json`:

```json
{
  "schema_version": "1.0.0",
  "tiers": {
    "standard": {
      "require_directory_contact_confirmation": true,
      "required_all": ["manager_callback"],
      "required_any_one_of": ["entra_verified_id", "out_of_band_token"]
    },
    "privileged": {
      "require_directory_contact_confirmation": true,
      "required_all": ["entra_verified_id", "peer_admin_callback"],
      "required_any_one_of": ["fido2_step_up", "out_of_band_token"]
    }
  }
}
```

### 9.3 Tamper-Evident Hash-Chained Ledger (`reset-audit.jsonl`)

Every verification attempt (`APPROVED` or `DENIED`) appends one compact JSON line to `reset-audit.jsonl`:

1. **Genesis Hash**: Record `sequence == 1` uses `prev_hash = "0" * 64` (64 lowercase ASCII zeros). Every subsequent record `N` sets `prev_hash = record[N - 1].entry_hash`.
2. **Canonical JSON Serialisation Rules**:
   - Build a dictionary of all `ResetVerificationRecord` fields **excluding `entry_hash`**.
   - Format `timestamp_utc` strictly in ISO-8601 UTC with `Z` suffix (`YYYY-MM-DDTHH:MM:SSZ`).
   - Serialise via `json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`.
   - Compute `entry_hash = hashlib.sha256(canonical_bytes).hexdigest()`.
3. **Append-Only Write Semantics**: Open the ledger with file locking (`fcntl.flock` on POSIX / fallback safe append on Windows) to prevent concurrent sequence collisions, write `canonical_full_line + "\n"`, and flush + `os.fsync()`.
4. **Integrity Checker (`entra-ai-audit reset-guard audit-verify`)**:
   - Reads the file line by line (rejecting blank/corrupted lines).
   - Validates every line against `ResetVerificationRecord`.
   - Verifies `sequence == expected_sequence` (starting at `1`).
   - Verifies `record.prev_hash == expected_prev_hash` (starting at `"0" * 64`).
   - Recomputes SHA-256 over the canonical payload without `entry_hash` and asserts exact equality with `record.entry_hash`.
   - Warns (without breaking historical imports) if `timestamp_utc` regresses relative to the prior record.
   - Exits with code `0` on full integrity pass, or code `3` reporting the exact failing line number and reason on tampering.

### 9.4 Security Limitations of Hash Chains & Practical Mitigations

A local SHA-256 hash chain detects in-place modification, field alteration, insertion, reordering, and deletion of interior records, **but it is not a complete defence on its own**:

| Limitation | Attack Scenario | Practical Mitigation |
| --- | --- | --- |
| **Tail truncation** | An adversary with write access deletes the final `k` lines (for example, erasing their own denied social-engineering attempt). The remaining prefix still validates cleanly. | Periodically export and anchor `(sequence, entry_hash)` checkpoints to an external append-only sink (SIEM ingestion, WORM/immutable cloud blob storage, or signed daily digest). |
| **Full rewrite from genesis** | An attacker with file overwrite access rewrites the entire file from `sequence = 1` with newly computed hashes. | Combine external hash checkpointing with append-only OS controls (`chattr +a` on Linux log hosts) and real-time SIEM forwarding. |
| **Unauthenticated operator identity** | A local user passes an arbitrary `--operator` string. | Run `reset-guard` on a managed jump host or wrapper that derives `operator_id` from authenticated OS/Entra identity and restricts file permissions to the service account. |

---

## 10. Stage 3: Least-Privilege Remediation Script Generator

### 10.1 Safety Architecture

`entra-ai-audit remediate --findings <json> --out <dir> --dry-run` turns deterministic JSON findings into auditable **PowerShell 7** (`#Requires -Version 7.2`) remediation scripts using the official `Microsoft.Graph` SDK.

Mandatory safety invariants baked into every generated script:

1. **Dry-Run (`-WhatIf`) by Default**: Every script declares `[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]` and explicitly defaults to dry-run (`-Execute` switch is required to turn off `$WhatIfPreference = $true`).
2. **Tenant Guard Pre-Flight Check**: Every script calls `Get-MgContext` and **aborts immediately** if the connected `TenantId` does not match the audited `tenant_id` from `findings.json`, preventing accidental execution against the wrong customer or production tenant.
3. **Pre-Flight State Snapshot & Impact Warning**: Prints the current Entra object state before proposing any change, alongside an explicit operational impact warning (e.g. active automation pipelines or mailbox integrations that may break).
4. **Rollback Notes**: Every script header and `REMEDIATION_MANIFEST.md` documents exact rollback parameters (original scopes, appRoleIds, owner IDs, or credential metadata) so IAM teams can log a complete change-request record.

### 10.2 Remediation Template Catalogue (`REM-001` to `REM-012`)

| Remediation ID | Rule ID | Target Action | Primary `Microsoft.Graph` Cmdlets |
| --- | --- | --- | --- |
| `REM-001` | `NHI-001` | Decouple transitive agent blueprint delegation link / review parent SP privileges | `Get-MgServicePrincipal`, `Remove-MgServicePrincipalAppRoleAssignment` (advisory review for preview agent blueprint links) |
| `REM-002` | `NHI-002` | Revoke risky `AllPrincipals` OAuth2 delegated permission grant (or narrow scope) | `Get-MgOauth2PermissionGrant`, `Remove-MgOauth2PermissionGrant`, `Update-MgOauth2PermissionGrant` |
| `REM-003` | `NHI-003` | Remove direct Tier 0 `AppRoleAssignment` on over-privileged SP | `Get-MgServicePrincipalAppRoleAssignment`, `Remove-MgServicePrincipalAppRoleAssignment` |
| `REM-004` | `NHI-004` | Assign accountable active human owner to orphaned NHI (and remove disabled owner) | `New-MgServicePrincipalOwnerByRef`, `Remove-MgServicePrincipalOwnerByRef` |
| `REM-005` | `NHI-005` | Assign active human sponsor and owner to autonomous AI agent blueprint | `New-MgServicePrincipalOwnerByRef` (+ Entra Agent ID sponsor assignment guidance) |
| `REM-006` | `NHI-006` | Flatten multi-hop agent blueprint delegation chain | Advisory governance review + `Get-MgServicePrincipal` inspection |
| `REM-007` | `NHI-007` | Remove excessive Graph `AppRoleAssignment` from Managed Identity | `Remove-MgServicePrincipalAppRoleAssignment` |
| `REM-008` | `NHI-008` | Stage rotation to short-lived certificate/federated credential and remove long-lived secret | `Add-MgApplicationKey` / `Remove-MgApplicationPassword` |
| `REM-009` | `NHI-009` | Purge retained expired client secrets/certificates | `Remove-MgApplicationPassword`, `Update-MgApplication` |
| `REM-010` | `NHI-010` | Disable stale NHI after owner confirmation | `Update-MgServicePrincipal -AccountEnabled:$false` |
| `REM-011` | `NHI-011` | Restrict unverified multi-tenant app assignment & revoke sensitive grants | `Update-MgServicePrincipal -AppRoleAssignmentRequired:$true`, `Remove-MgOauth2PermissionGrant` |
| `REM-012` | `NHI-012` | Schedule controlled rotation for credentials expiring within 30 days | `Get-MgApplication` (pre-expiry rotation checklist) |

### 10.3 Example Generated PowerShell 7 Snippets

#### Example 1: `REM-002` - Revoke Risky Tenant-Wide OAuth2 Permission Grant

```powershell
#Requires -Version 7.2
#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Identity.SignIns

<#
.SYNOPSIS
    [REM-002] Revoke risky tenant-wide (AllPrincipals) OAuth2 grant for unverified publisher.
    Finding ID : FND-NHI-002-example
    Subject    : Cymru Cloud Widgets Connector (20000000-0000-4000-8000-000000000003)
    Grant ID   : 50000000-0000-4000-8000-000000000001
    Scopes     : Mail.ReadWrite Files.Read.All Directory.Read.All

.NOTES
    PRE-FLIGHT IMPACT WARNING:
    Revoking this AllPrincipals grant will immediately invalidate delegated access for all
    users relying on 'Cymru Cloud Widgets Connector'. Confirm business impact and notify
    the listed owner (Finance Operations Manager) before passing -Execute.

    ROLLBACK NOTES:
    To restore least-privilege access after business validation, re-create a scoped grant
    using New-MgOauth2PermissionGrant with ConsentType='Principal' (or minimal scopes only)
    for ClientId '20000000-0000-4000-8000-000000000003' and ResourceId '20000000-0000-4000-8000-000000000001'.
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch]$Execute
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $Execute) {
    $WhatIfPreference = $true
    Write-Warning "DRY-RUN MODE ACTIVE (-WhatIf). Re-run with -Execute after change-board approval."
}

$ExpectedTenantId = '11111111-2222-4333-8444-555555555555'
$GrantId          = '50000000-0000-4000-8000-000000000001'

$ctx = Get-MgContext
if (-not $ctx -or $ctx.TenantId -ne $ExpectedTenantId) {
    throw "Tenant guardrail failed. Expected TenantId '$ExpectedTenantId', connected to '$($ctx.TenantId)'."
}

$existing = Get-MgOauth2PermissionGrant -OAuth2PermissionGrantId $GrantId
Write-Host "Current grant state: ClientId=$($existing.ClientId) ConsentType=$($existing.ConsentType) Scope='$($existing.Scope)'"

if ($PSCmdlet.ShouldProcess("OAuth2PermissionGrant $GrantId ($($existing.Scope))", "Revoke AllPrincipals grant")) {
    Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId $GrantId
}
```

#### Example 2: `REM-003` - Remove Over-Privileged Application Role Assignment

```powershell
#Requires -Version 7.2
#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Applications

<#
.SYNOPSIS
    [REM-003] Remove Tier 0 Microsoft Graph AppRoleAssignment from Service Principal.
    Subject      : Legacy ERP Directory Sync (20000000-0000-4000-8000-000000000004)
    AssignmentId : 60000000-0000-4000-8000-000000000003
    Role Value   : Directory.ReadWrite.All

.NOTES
    PRE-FLIGHT IMPACT WARNING:
    Removing Directory.ReadWrite.All stops write operations to Entra directory objects
    performed by 'Legacy ERP Directory Sync'. Note this principal has been inactive for
    226 days as of 2026-06-15, indicating low breakage probability, but verify ERP batch logs.

    ROLLBACK NOTES:
    New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId '20000000-0000-4000-8000-000000000004' `
        -PrincipalId '20000000-0000-4000-8000-000000000004' `
        -ResourceId '20000000-0000-4000-8000-000000000001' `
        -AppRoleId '19dbc75e-c2e2-444c-a770-ec69d8559fc7'
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param([switch]$Execute)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Execute) { $WhatIfPreference = $true }

$ExpectedTenantId   = '11111111-2222-4333-8444-555555555555'
$ServicePrincipalId = '20000000-0000-4000-8000-000000000004'
$AssignmentId       = '60000000-0000-4000-8000-000000000003'

$ctx = Get-MgContext
if (-not $ctx -or $ctx.TenantId -ne $ExpectedTenantId) {
    throw "Tenant guardrail failed. Expected '$ExpectedTenantId', got '$($ctx.TenantId)'."
}

if ($PSCmdlet.ShouldProcess("AppRoleAssignment $AssignmentId (Directory.ReadWrite.All)", "Remove from $ServicePrincipalId")) {
    Remove-MgServicePrincipalAppRoleAssignment `
        -ServicePrincipalId $ServicePrincipalId `
        -AppRoleAssignmentId $AssignmentId
}
```

#### Example 3: `REM-009` + `REM-004` - Remove Expired Secret & Assign Accountable Owner

```powershell
#Requires -Version 7.2
#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Applications

<#
.SYNOPSIS
    [REM-009 / REM-004] Purge expired passwordCredential and assign active owner to NHI.
    Subject    : Legacy ERP Directory Sync (SP: 20000000-0000-4000-8000-000000000004)
    ExpiredKey : 70000000-0000-4000-8000-000000000001 (expired 2026-02-01T00:00:00Z)

.NOTES
    PRE-FLIGHT IMPACT WARNING:
    Removing an already-expired secret has zero runtime impact. Assigning a new owner
    grants that user management rights over the Service Principal; verify the supplied
    NewOwnerObjectId belongs to an active, authorised IAM or application owner.

    ROLLBACK NOTES:
    Expired secrets cannot and should not be restored. To remove an assigned owner, run:
    Remove-MgServicePrincipalOwnerByRef -ServicePrincipalId '<spId>' -DirectoryObjectId '<ownerId>'
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [string]$ApplicationObjectId,

    [Parameter(Mandatory = $true)]
    [string]$NewOwnerObjectId,

    [switch]$Execute
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Execute) { $WhatIfPreference = $true }

$ExpectedTenantId   = '11111111-2222-4333-8444-555555555555'
$ServicePrincipalId = '20000000-0000-4000-8000-000000000004'
$ExpiredKeyId       = '70000000-0000-4000-8000-000000000001'

$ctx = Get-MgContext
if (-not $ctx -or $ctx.TenantId -ne $ExpectedTenantId) {
    throw "Tenant guardrail failed. Expected '$ExpectedTenantId', got '$($ctx.TenantId)'."
}

if ($PSCmdlet.ShouldProcess("Expired credential $ExpiredKeyId on App $ApplicationObjectId", "Remove-MgApplicationPassword")) {
    Remove-MgApplicationPassword -ApplicationId $ApplicationObjectId -KeyId $ExpiredKeyId
}

$ownerBody = @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$NewOwnerObjectId" }
if ($PSCmdlet.ShouldProcess("ServicePrincipal $ServicePrincipalId", "Assign active owner $NewOwnerObjectId")) {
    New-MgServicePrincipalOwnerByRef -ServicePrincipalId $ServicePrincipalId -BodyParameter $ownerBody
}
```

---

## 11. Stage 1-3 Build Plan, Testing & Verification Strategy

### 11.1 Phased Delivery Milestones & Acceptance Criteria

#### Stage 1: MVP Offline Threat Auditor, Synthetic Tenant & Evidence Pack

**Scope**:
- Repository scaffolding (`pyproject.toml`, `README.md`, `AGENTS.md`, `SECURITY.md`, `LICENSE`, `.github/workflows/ci.yml`, `docs/architecture.md`).
- Full Pydantic v2 models (`enums.py`, `entities.py`, `permissions.py`, `findings.py`, `snapshot.py`).
- Bundled offline synthetic fixture (`fixtures/demo_tenant/`) for `Severn Valley Logistics Ltd` + golden `expected_findings.json`.
- Graph builder (`graph_builder.py`), bounded BFS traversal (`traversal.py`), sensitive permission catalogue (`catalogue.py`), deterministic rule engine (`NHI-001` through `NHI-012`), deduplication and stable `finding_id`, transparent 0-100 risk scoring (`scoring.py`).
- Control mapping registry (`mapping/frameworks.py`) with `verify against published source` transparency notes.
- Pure-Python inline SVG attack-path renderer (`svg_graph.py`), single-file strict-CSP HTML Executive Evidence Report (`executive_report.html.j2`), Markdown evidence report (`audit_report.md.j2`), and canonical JSON exporter.
- Typer CLI supporting `entra-ai-audit --demo` and `entra-ai-audit scan --input ... --out ... --format ... --fail-on ...`.

**Stage 1 Acceptance Criteria**:
1. `entra-ai-audit --demo` completes in under 5 seconds locally (well under the 30-second budget), exits `0`, and produces `executive-report.html`, `audit-report.md`, and `findings.json`.
2. Golden regression test passes 100% against `expected_findings.json` (18 findings, all 12 rules triggered, 3 negative-control entities clean, risk score `98 / 100`, Grade `F`).
3. HTML report contains the exact required CSP `<meta>` header, zero `<script` tags, zero external URLs in runtime assets, CSS-only severity filters, and valid inline `<svg>` attack-path diagram.
4. `ruff check .`, `ruff format --check .`, `mypy src tests`, and `pytest` all pass with zero errors and >= 90% line coverage on `src/entra_ai_audit/`.
5. Public-safety test confirms zero em dashes (`U+2014`), zero en dashes (`U+2013`), and zero personal/employer identifiers across the repository.

#### Stage 2: Deepfake-Resistant Helpdesk Reset Guard & Tamper-Evident Ledger

**Scope**:
- `ResetVerificationRecord` & `ResetPolicyConfig` models (`models/reset_guard.py`).
- Policy tier evaluator (`reset_guard/policy.py`), canonical SHA-256 hash-chained JSONL writer (`reset_guard/ledger.py`), integrity verifier (`reset_guard/verifier.py`).
- CLI subcommands `entra-ai-audit reset-guard init|verify|audit-verify` and runbook (`docs/reset-guard-runbook.md`).

**Stage 2 Acceptance Criteria**:
1. `standard` and `privileged` tiers enforce all mandatory checks and reject unconfirmed directory contact or missing checks with `outcome=DENIED` (exit code `2`) while still logging the denial.
2. `audit-verify` returns exit code `0` on valid chains and exit code `3` with pinpoint line diagnostics on any modified field, deleted interior line, reordered line, or corrupted hash.
3. Canonical JSON serialisation is deterministic across OSes and Python runs.

#### Stage 3: Dry-Run PowerShell Remediation Generator & Optional Live Graph Mode

**Scope**:
- PowerShell 7 `-WhatIf` script generator (`remediation/generator.py` + Jinja2 `.ps1.j2` templates for `REM-001`..`REM-012`) and `REMEDIATION_MANIFEST.md`.
- Optional `[graph]` extra (`ingest/graph_client.py`, `ingest/snapshot_writer.py`), `entra-ai-audit scan --graph`, and `docs/graph-permissions.md`.

**Stage 3 Acceptance Criteria**:
1. Every generated `.ps1` file includes `#Requires -Version 7.2`, `SupportsShouldProcess`, `$WhatIfPreference = $true` default, tenant ID guardrail, pre-flight impact warning, and rollback notes.
2. Mocked `httpx`/`msal` test suite verifies `@odata.nextLink` pagination, `429 Retry-After` backoff, `--strict-readonly` rejection of write scopes (exit code `4`), graceful degradation on beta endpoint `403/404`, and round-trip offline snapshot re-audit parity.

### 11.2 Verification & Test Plan

| Test Suite File | Coverage Focus | Key Assertions |
| --- | --- | --- |
| `tests/test_models.py` | Pydantic v2 validation | Rejects `end_date_time <= start_date_time`, normalises naive timestamps to UTC, rejects duplicate entity IDs in `TenantSnapshot`, parses OAuth scopes deterministically. |
| `tests/test_rules.py` | Rules `NHI-001`..`NHI-012` | Dedicated positive and negative unit tests for every single rule, verifying boundary conditions (e.g. lifetime 365d vs 366d, expiry 30d vs 31d, stale 89d vs 90d, disabled owner vs active owner, deduplication). |
| `tests/test_traversal.py` | Graph BFS edge cases | Direct cycle (`A -> B -> A`), self-loop (`A -> A`), 3-node cycle (`A -> B -> C -> A`), diamond convergence (`A -> B -> D` and `A -> C -> D`), max-depth cutoff (`depth = 6` stopped at `5`), disconnected components, deterministic ordering. |
| `tests/test_scoring.py` | Risk score & grade bands | Verifies exact cap enforcement per category, `0` score on empty/clean tenant (Grade A), `98` score on demo tenant (Grade F), grade boundaries (`15/16`, `35/36`, `60/61`, `80/81`). |
| `tests/test_demo_golden.py` | End-to-end `--demo` | Runs CLI via `typer.testing.CliRunner`, compares generated `findings.json` against `fixtures/demo_tenant/expected_findings.json`, asserts runtime < 5 seconds and exit code `0`; asserts `--fail-on critical` exits `2`. |
| `tests/test_reporting_csp.py` | HTML CSP & offline safety | Asserts exact CSP `<meta>` tag, zero `<script` substrings (case-insensitive), zero `http://` or `https://` inside `src=`, `href=` stylesheets, or CSS `url(...)`, valid inline `<svg` and CSS radio filter controls, and non-empty Markdown output. |
| `tests/test_scale_performance.py` | 500+ entity scale test | Synthesises a tenant with 200 users, 250 service principals, 50 managed identities, 60 AI agent blueprints (560 entities total) plus 400 assignments/grants; asserts full scan + HTML/MD/JSON generation finishes in `< 5.0` seconds with bounded memory. |
| `tests/test_reset_guard.py` | Stage 2 hash-chain & policy | Verifies `init`, `verify` (`APPROVED` and `DENIED`), `audit-verify`, and tamper detection for: single-byte payload edit, deleted middle record, swapped lines, invalid `prev_hash`, invalid `entry_hash`. |
| `tests/test_remediation.py` | Stage 3 dry-run scripts | Asserts all generated `.ps1` scripts enforce `-WhatIf` by default, verify `TenantId`, and contain impact warnings and rollback notes. |
| `tests/test_graph_client.py` | Stage 3 Graph ingestion | Mocked `httpx.MockTransport` testing `@odata.nextLink` across 3 pages, HTTP `429` with `Retry-After`, write-scope rejection (`exit 4`), and beta `404` fallback. |
| `tests/test_public_safety.py` | Hygiene & compliance | Scans tracked source, docs, fixtures, and templates asserting zero U+2014 (em dash), zero U+2013 (en dash), and zero non-`.example` email addresses. |

### 11.3 CI Workflow Specification (`.github/workflows/ci.yml`)

```yaml
name: CI

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        python-version: ["3.12", "3.13"]

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python ${{ matrix.python-version }}
        uses: actions/setup-python@v5
        with:
          python-version: ${{ matrix.python-version }}

      - name: Install package with dev dependencies
        run: |
          python -m pip install --upgrade pip
          pip install -e ".[dev]"

      - name: Lint and format check (ruff)
        run: |
          ruff check src tests
          ruff format --check src tests

      - name: Static type check (mypy)
        run: mypy src tests

      - name: Run test suite with coverage
        run: pytest --cov=entra_ai_audit --cov-report=term-missing

      - name: Smoke test offline --demo CLI
        run: |
          entra-ai-audit --demo --out ./ci-demo-out
          test -f ./ci-demo-out/executive-report.html
          test -f ./ci-demo-out/audit-report.md
          test -f ./ci-demo-out/findings.json

      - name: Upload demo HTML evidence pack
        if: matrix.python-version == '3.12'
        uses: actions/upload-artifact@v4
        with:
          name: demo-executive-report
          path: ./ci-demo-out/
```

### 11.4 Ready-to-Use `agy` Stage 1 Build Brief

Copy and paste the brief below to initiate Stage 1 implementation immediately once this specification is approved:

```markdown
Build Stage 1 of `entra-ai-identity-auditor` strictly following `IMPLEMENTATION_PLAN.md` in the current working directory.

NON-NEGOTIABLE CONSTRAINTS:
- Local-only work: do NOT run `git push`, do NOT add git remotes, do NOT create a GitHub repository, and do NOT access external networks except as strictly needed for local Python dev dependency installation if not already cached (prefer offline/local environment where available).
- British English throughout all code comments, docstrings, templates, CLI text, and documentation (organisation, sanitise, authorisation, colour, behaviour, licence as noun).
- ZERO em dashes (U+2014) and ZERO en dashes (U+2013) anywhere in any file. Use colons, commas, parentheses, or ASCII hyphens (-). Enforce this in `tests/test_public_safety.py`.
- 100% public-safe: zero real employer, client, vendor/NDA, or personal names, emails, or contact details. Use only the fictional UK SME tenants (`Severn Valley Logistics Ltd`, `Cymru Cloud Widgets Ltd`) with `.example` domains and portfolio links `https://github.com/rhysjwales` and `https://rhysj.wales`.
- Preserve honest `"verify against published source"` notes on framework control mappings where exact 2026 clause wording is unverified. No emojis.

STAGE 1 DELIVERABLES:
1. Create `pyproject.toml` (Python 3.12+, typer, rich, pydantic>=2, jinja2; optional `[graph]` and `[dev]` extras; entrypoint `entra-ai-audit`), `README.md`, `AGENTS.md`, `SECURITY.md`, `LICENSE` (MIT), `docs/architecture.md`, and `.github/workflows/ci.yml`.
2. Implement Pydantic v2 schemas in `src/entra_ai_audit/models/` (`enums.py`, `entities.py`, `permissions.py`, `findings.py`, `snapshot.py`, plus `reset_guard.py` schema stub ready for Stage 2).
3. Create the complete deterministic offline fixture in `fixtures/demo_tenant/` (`Severn Valley Logistics Ltd`, `as_of_date = 2026-06-15T00:00:00Z`) matching every entity GUID, credential window, permission grant, app role assignment, negative control, and `expected_findings.json` (18 findings, risk score 98, Grade F) defined in Section 4.
4. Implement the offline loader (`ingest/loader.py`), sensitive permission catalogue (`engine/catalogue.py`), deterministic graph builder (`engine/graph_builder.py`), bounded BFS traversal with cycle detection (`engine/traversal.py`), all 12 rules `NHI-001`..`NHI-012` with deduplication and stable finding IDs (`engine/rules.py`), capped 0-100 risk scoring (`engine/scoring.py`), framework mappings (`mapping/frameworks.py`), and orchestrator (`engine/runner.py`).
5. Implement pure-Python inline SVG attack-path graph rendering (`reporting/svg_graph.py`), single-file HTML Executive Evidence Report (`reporting/html_renderer.py` + `templates/executive_report.html.j2`) enforcing exact CSP `"default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:;"` with zero `<script>` tags, CSS-only severity filters, dark/light & print styles, plus Markdown (`audit_report.md.j2`) and canonical JSON renderers.
6. Implement the Stage 1 CLI in `src/entra_ai_audit/cli.py`: `entra-ai-audit --demo` and `entra-ai-audit scan --input <path> --out <dir> --format html,md,json --fail-on <sev>` with documented exit codes (`0`, `1`, `2`).
7. Implement the full Stage 1 pytest suite (`test_models.py`, `test_rules.py`, `test_traversal.py`, `test_scoring.py`, `test_demo_golden.py`, `test_reporting_csp.py`, `test_scale_performance.py` with 500+ entities, and `test_public_safety.py`).

VERIFICATION BEFORE FINISHING:
- Run `ruff check src tests`, `ruff format --check src tests`, `mypy src tests`, and `pytest --cov=entra_ai_audit`.
- Run `entra-ai-audit --demo` and confirm execution < 5 seconds and all three reports (`executive-report.html`, `audit-report.md`, `findings.json`) are generated cleanly.
- Verify zero U+2014 or U+2013 characters exist across all created files.
```
