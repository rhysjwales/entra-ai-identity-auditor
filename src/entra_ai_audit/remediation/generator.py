"""Generate dry-run (-WhatIf) PowerShell 7 remediation scripts from findings.json."""

import json
import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from pydantic import ValidationError

from entra_ai_audit.engine.packs import pack_for_rule, parse_packs
from entra_ai_audit.models.findings import AuditFinding, AuditReport
from entra_ai_audit.reporting.markdown_renderer import md_table_escape


class RemediationError(Exception):
    """Raised when findings cannot be loaded or remediation scripts cannot be generated."""


@dataclass(frozen=True)
class RemediationSpec:
    """Metadata describing a REM-xxx remediation template."""

    remediation_id: str
    rule_id: str
    action_slug: str
    template_name: str
    required_modules: tuple[str, ...]
    required_scopes: tuple[str, ...]
    impact_summary: str
    rollback_summary: str


REMEDIATION_SPECS: dict[str, RemediationSpec] = {
    "REM-001": RemediationSpec(
        remediation_id="REM-001",
        rule_id="NHI-001",
        action_slug="Break-AgentDelegationChain",
        template_name="REM-001.ps1.j2",
        required_modules=("Microsoft.Graph.Authentication", "Microsoft.Graph.Applications"),
        required_scopes=(
            "Application.ReadWrite.All",
            "Directory.Read.All",
        ),
        impact_summary=(
            "Decoupling agent delegation or revoking Tier 0 app roles on bridge service "
            "principals immediately blocks inherited high-privilege Graph calls from the "
            "agent workflow."
        ),
        rollback_summary=(
            "Re-grant least-privilege scoped permissions or re-link the approved parent "
            "principal only after formal architecture and risk sign-off."
        ),
    ),
    "REM-002": RemediationSpec(
        remediation_id="REM-002",
        rule_id="NHI-002",
        action_slug="Revoke-UnverifiedOAuthGrant",
        template_name="REM-002.ps1.j2",
        required_modules=(
            "Microsoft.Graph.Authentication",
            "Microsoft.Graph.Identity.SignIns",
        ),
        required_scopes=("DelegatedPermissionGrant.ReadWrite.All",),
        impact_summary=(
            "Revoking tenant-wide (AllPrincipals) OAuth2 consent immediately stops delegated "
            "access for all users using this unverified client application or agent."
        ),
        rollback_summary=(
            "Recreate a strictly scoped Principal grant via New-MgOauth2PermissionGrant "
            "using minimal scopes and named pilot users after publisher verification."
        ),
    ),
    "REM-003": RemediationSpec(
        remediation_id="REM-003",
        rule_id="NHI-003",
        action_slug="Remove-Tier0AppRoleAssignment",
        template_name="REM-003.ps1.j2",
        required_modules=("Microsoft.Graph.Authentication", "Microsoft.Graph.Applications"),
        required_scopes=("AppRoleAssignment.ReadWrite.All", "Application.Read.All"),
        impact_summary=(
            "Removing direct Tier 0 application permissions stops automated Graph write "
            "or directory administration calls executed by this service principal."
        ),
        rollback_summary=(
            "Re-add the specific appRoleId via New-MgServicePrincipalAppRoleAssignment "
            "if a critical production workload breaks, then migrate to least privilege."
        ),
    ),
    "REM-004": RemediationSpec(
        remediation_id="REM-004",
        rule_id="NHI-004",
        action_slug="Assign-ActiveNhiOwner",
        template_name="REM-004.ps1.j2",
        required_modules=("Microsoft.Graph.Authentication", "Microsoft.Graph.Applications"),
        required_scopes=("Application.ReadWrite.All",),
        impact_summary=(
            "Assigning an active human owner grants that user management rights over the "
            "non-human identity and removes disabled legacy owners without disrupting runtime."
        ),
        rollback_summary=(
            "Remove the newly added owner with Remove-MgServicePrincipalOwnerByRef and "
            "assign an alternative authorised IAM sponsor."
        ),
    ),
    "REM-005": RemediationSpec(
        remediation_id="REM-005",
        rule_id="NHI-005",
        action_slug="Assign-AutonomousAgentSponsor",
        template_name="REM-005.ps1.j2",
        required_modules=("Microsoft.Graph.Authentication", "Microsoft.Graph.Applications"),
        required_scopes=("Application.ReadWrite.All",),
        impact_summary=(
            "Assigning an active human owner and recording a human sponsor establishes "
            "accountability for autonomous agent execution without breaking runtime calls."
        ),
        rollback_summary=(
            "Remove the assigned owner with Remove-MgServicePrincipalOwnerByRef or "
            "update the Entra Agent ID sponsor assignment."
        ),
    ),
    "REM-006": RemediationSpec(
        remediation_id="REM-006",
        rule_id="NHI-006",
        action_slug="Flatten-AgentDelegationSprawl",
        template_name="REM-006.ps1.j2",
        required_modules=("Microsoft.Graph.Authentication", "Microsoft.Graph.Applications"),
        required_scopes=("Application.ReadWrite.All",),
        impact_summary=(
            "Inspects multi-hop agent delegation chains and optionally disables the "
            "downstream autonomous agent until flattened to a single explicit identity boundary."
        ),
        rollback_summary=(
            "Re-enable the agent service principal with Update-MgServicePrincipal "
            "-AccountEnabled:$true once single-hop delegation and consent are validated."
        ),
    ),
    "REM-007": RemediationSpec(
        remediation_id="REM-007",
        rule_id="NHI-007",
        action_slug="Remove-ManagedIdentityTier0Role",
        template_name="REM-007.ps1.j2",
        required_modules=("Microsoft.Graph.Authentication", "Microsoft.Graph.Applications"),
        required_scopes=("AppRoleAssignment.ReadWrite.All", "Application.Read.All"),
        impact_summary=(
            "Removing Tier 0 Microsoft Graph app roles from a Managed Identity will break "
            "any Azure workload relying on directory-wide write capabilities."
        ),
        rollback_summary=(
            "Re-assign the original appRoleId with New-MgServicePrincipalAppRoleAssignment "
            "after confirming workload requirements, and replace with read-only roles."
        ),
    ),
    "REM-008": RemediationSpec(
        remediation_id="REM-008",
        rule_id="NHI-008",
        action_slug="Rotate-LongLivedCredential",
        template_name="REM-008.ps1.j2",
        required_modules=("Microsoft.Graph.Authentication", "Microsoft.Graph.Applications"),
        required_scopes=("Application.ReadWrite.All",),
        impact_summary=(
            "Two-phase credential rotation: stage a replacement short-lived credential "
            "first (-StageReplacement) or deploy a certificate/federated credential, "
            "then confirm cutover (-ReplacementVerified) before removing long-lived secrets."
        ),
        rollback_summary=(
            "Deleted client secrets cannot be recovered; provision a new short-lived "
            "credential via Add-MgApplicationKey or Add-MgApplicationPassword and update "
            "the workload secret store."
        ),
    ),
    "REM-009": RemediationSpec(
        remediation_id="REM-009",
        rule_id="NHI-009",
        action_slug="Purge-ExpiredCredentials",
        template_name="REM-009.ps1.j2",
        required_modules=("Microsoft.Graph.Authentication", "Microsoft.Graph.Applications"),
        required_scopes=("Application.ReadWrite.All",),
        impact_summary=(
            "Removing already-expired credentials has zero runtime impact and improves "
            "credential hygiene."
        ),
        rollback_summary=(
            "Expired credentials cannot and should not be restored; retain change ticket "
            "evidence of removed keyIds."
        ),
    ),
    "REM-010": RemediationSpec(
        remediation_id="REM-010",
        rule_id="NHI-010",
        action_slug="Disable-StaleNonHumanIdentity",
        template_name="REM-010.ps1.j2",
        required_modules=("Microsoft.Graph.Authentication", "Microsoft.Graph.Applications"),
        required_scopes=("Application.ReadWrite.All",),
        impact_summary=(
            "Disabling an inactive service principal prevents token issuance for any "
            "infrequent quarterly or annual batch jobs; confirm with the owner before execution."
        ),
        rollback_summary=(
            "Re-enable immediately with Update-MgServicePrincipal "
            "-ServicePrincipalId '<id>' -AccountEnabled:$true if a legitimate workload fails."
        ),
    ),
    "REM-011": RemediationSpec(
        remediation_id="REM-011",
        rule_id="NHI-011",
        action_slug="Restrict-UnverifiedMultiTenantApp",
        template_name="REM-011.ps1.j2",
        required_modules=(
            "Microsoft.Graph.Authentication",
            "Microsoft.Graph.Applications",
            "Microsoft.Graph.Identity.SignIns",
        ),
        required_scopes=(
            "Application.ReadWrite.All",
            "DelegatedPermissionGrant.ReadWrite.All",
        ),
        impact_summary=(
            "Enabling AppRoleAssignmentRequired restricts sign-ins to explicitly assigned "
            "users or groups, preventing unapproved tenant-wide exposure to an unverified "
            "multi-tenant publisher."
        ),
        rollback_summary=(
            "Assign approved users via New-MgServicePrincipalAppRoleAssignedTo or revert "
            "AppRoleAssignmentRequired:$false only under documented risk acceptance."
        ),
    ),
    "REM-012": RemediationSpec(
        remediation_id="REM-012",
        rule_id="NHI-012",
        action_slug="Prepare-ExpiringCredentialRotation",
        template_name="REM-012.ps1.j2",
        required_modules=("Microsoft.Graph.Authentication", "Microsoft.Graph.Applications"),
        required_scopes=("Application.ReadWrite.All",),
        impact_summary=(
            "Pre-expiry rotation inspection and overlap staging prevents unplanned outages "
            "and emergency unreviewed secret creation."
        ),
        rollback_summary=(
            "If a newly staged credential fails validation, keep the existing valid key "
            "active until cutover and remove the staged key via Remove-MgApplicationPassword."
        ),
    ),
    "REM-GRP-001": RemediationSpec(
        remediation_id="REM-GRP-001",
        rule_id="GRP-001",
        action_slug="Remove-NestedGroupPrivilegeLink",
        template_name="REM-GRP-001.ps1.j2",
        required_modules=("Microsoft.Graph.Authentication", "Microsoft.Graph.Groups"),
        required_scopes=("GroupMember.ReadWrite.All", "Group.Read.All"),
        impact_summary=(
            "Removing a nested group link immediately revokes inherited directory role or "
            "sensitive app access for members of the child group. Refuses Graph mutation on "
            "AD-synced groups and provides on-premises AD guidance."
        ),
        rollback_summary=(
            "Re-add the child group or grant explicit PIM-eligible membership to approved "
            "principals after verifying business justification."
        ),
    ),
    "REM-GRP-002": RemediationSpec(
        remediation_id="REM-GRP-002",
        rule_id="GRP-002",
        action_slug="Migrate-HybridSyncedPrivilegedGroup",
        template_name="REM-GRP-002.ps1.j2",
        required_modules=("Microsoft.Graph.Authentication", "Microsoft.Graph.Groups"),
        required_scopes=("Group.Read.All",),
        impact_summary=(
            "Read-only verification and hybrid migration advisory. Refuses Microsoft Graph "
            "mutation on on-premises AD-synced groups and outputs ActiveDirectory module "
            "and cloud-native migration commands."
        ),
        rollback_summary=(
            "Retain the legacy AD group in read-only audit mode until all cloud roles and "
            "app assignments are validated on the cloud-native replacement group."
        ),
    ),
    "REM-GRP-003": RemediationSpec(
        remediation_id="REM-GRP-003",
        rule_id="GRP-003",
        action_slug="Assign-PrivilegedGroupOwner",
        template_name="REM-GRP-003.ps1.j2",
        required_modules=(
            "Microsoft.Graph.Authentication",
            "Microsoft.Graph.Groups",
            "Microsoft.Graph.Users",
        ),
        required_scopes=("Group.ReadWrite.All", "User.Read.All"),
        impact_summary=(
            "Assigns an active human owner and cleans up disabled legacy owners on "
            "cloud-native privileged groups. Refuses Graph mutation on AD-synced groups."
        ),
        rollback_summary=(
            "Remove the newly assigned owner with Remove-MgGroupOwnerByRef and nominate an "
            "alternative active IAM steward."
        ),
    ),
    "REM-GRP-004": RemediationSpec(
        remediation_id="REM-GRP-004",
        rule_id="GRP-004",
        action_slug="Tighten-DynamicPrivilegedGroupRule",
        template_name="REM-GRP-004.ps1.j2",
        required_modules=("Microsoft.Graph.Authentication", "Microsoft.Graph.Groups"),
        required_scopes=("Group.ReadWrite.All",),
        impact_summary=(
            "Tightening a dynamic membership rule and ensuring processing state 'On' "
            "re-evaluates group membership and removes guests or out-of-scope users."
        ),
        rollback_summary=(
            "Restore the previously documented membership rule string via Update-MgGroup "
            "after confirming required user attributes."
        ),
    ),
    "REM-PIM-001": RemediationSpec(
        remediation_id="REM-PIM-001",
        rule_id="PIM-001",
        action_slug="Convert-StandingRoleToPimEligible",
        template_name="REM-PIM-001.ps1.j2",
        required_modules=(
            "Microsoft.Graph.Authentication",
            "Microsoft.Graph.Identity.Governance",
        ),
        required_scopes=("RoleManagement.ReadWrite.Directory",),
        impact_summary=(
            "Converts permanent standing Tier-0 directory role assignments to time-bound "
            "PIM eligibility while enforcing a minimum of 2 Global Administrators."
        ),
        rollback_summary=(
            "Re-activate the role through PIM or assign a time-bounded active schedule "
            "via New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest."
        ),
    ),
    "REM-PIM-002": RemediationSpec(
        remediation_id="REM-PIM-002",
        rule_id="PIM-002",
        action_slug="Harden-PimRoleActivationPolicy",
        template_name="REM-PIM-002.ps1.j2",
        required_modules=(
            "Microsoft.Graph.Authentication",
            "Microsoft.Graph.Identity.Governance",
        ),
        required_scopes=("RoleManagementPolicy.ReadWrite.Directory",),
        impact_summary=(
            "Enforces maximum 4-hour activation duration (<= 8h benchmark), MFA, "
            "justification, and peer approval on Tier-0 PIM activation policies."
        ),
        rollback_summary=(
            "Adjust approval stages or activation duration back via "
            "Update-MgPolicyRoleManagementPolicyRule under change control."
        ),
    ),
    "REM-PIM-003": RemediationSpec(
        remediation_id="REM-PIM-003",
        rule_id="PIM-003",
        action_slug="Remediate-GlobalAdminAndBreakGlass",
        template_name="REM-PIM-003.ps1.j2",
        required_modules=(
            "Microsoft.Graph.Authentication",
            "Microsoft.Graph.Identity.Governance",
        ),
        required_scopes=("RoleManagement.ReadWrite.Directory",),
        impact_summary=(
            "Trims excess Global Administrator assignments toward the 2 to 4 benchmark "
            "with a mandatory guardrail retaining at least 2 Global Administrators, or "
            "outputs break-glass hardening guidance."
        ),
        rollback_summary=(
            "Re-provision PIM eligibility for any administrator removed in error via "
            "New-MgRoleManagementDirectoryRoleEligibilityScheduleRequest."
        ),
    ),
    "REM-CA-001": RemediationSpec(
        remediation_id="REM-CA-001",
        rule_id="CA-001",
        action_slug="Deploy-BaselineConditionalAccessReportOnly",
        template_name="REM-CA-001.ps1.j2",
        required_modules=(
            "Microsoft.Graph.Authentication",
            "Microsoft.Graph.Identity.SignIns",
            "Microsoft.Graph.Users",
        ),
        required_scopes=("Policy.ReadWrite.ConditionalAccess", "User.Read.All"),
        impact_summary=(
            "Creates missing legacy-authentication block and baseline MFA Conditional "
            "Access policies strictly in report-only mode (enabledForReportingButNotEnforced) "
            "with mandatory break-glass user exclusions."
        ),
        rollback_summary=(
            "Delete or disable the report-only policy via "
            "Remove-MgIdentityConditionalAccessPolicy before switching State to 'enabled'."
        ),
    ),
    "REM-CA-002": RemediationSpec(
        remediation_id="REM-CA-002",
        rule_id="CA-002",
        action_slug="Deploy-PhishingResistantAdminMfaReportOnly",
        template_name="REM-CA-002.ps1.j2",
        required_modules=(
            "Microsoft.Graph.Authentication",
            "Microsoft.Graph.Identity.SignIns",
            "Microsoft.Graph.Users",
        ),
        required_scopes=("Policy.ReadWrite.ConditionalAccess", "User.Read.All"),
        impact_summary=(
            "Creates a report-only Conditional Access policy requiring phishing-resistant "
            "MFA (FIDO2 / passkeys / Windows Hello) for privileged roles with mandatory "
            "break-glass user exclusions."
        ),
        rollback_summary=(
            "Remove or disable the report-only policy before enabling until all "
            "administrators have registered FIDO2 or passkey credentials."
        ),
    ),
    "REM-CA-003": RemediationSpec(
        remediation_id="REM-CA-003",
        rule_id="CA-003",
        action_slug="Harden-WorkloadCaAndPolicyExclusions",
        template_name="REM-CA-003.ps1.j2",
        required_modules=(
            "Microsoft.Graph.Authentication",
            "Microsoft.Graph.Identity.SignIns",
            "Microsoft.Graph.Users",
        ),
        required_scopes=("Policy.ReadWrite.ConditionalAccess", "User.Read.All"),
        impact_summary=(
            "Creates a report-only Workload Identity Conditional Access policy for "
            "high-privilege service principals or tightens overbroad policy exclusions "
            "to verified break-glass accounts only."
        ),
        rollback_summary=(
            "Restore documented policy exclusions or delete the report-only Workload "
            "Identity CA policy if sign-in logs reveal unexpected workload locations."
        ),
    ),
}

_SLUG_RE = re.compile(r"[^A-Za-z0-9]+")

# Unicode characters treated by PowerShell 7 as single-quote string delimiters
# (U+2018..U+201B) plus quote-like apostrophe/prime characters that must be
# neutralised before interpolating untrusted strings into PowerShell scripts.
_PS_UNICODE_SINGLE_QUOTES: frozenset[str] = frozenset(
    {
        "\u2018",  # LEFT SINGLE QUOTATION MARK
        "\u2019",  # RIGHT SINGLE QUOTATION MARK
        "\u201a",  # SINGLE LOW-9 QUOTATION MARK
        "\u201b",  # SINGLE HIGH-REVERSED-9 QUOTATION MARK
        "\u02bc",  # MODIFIER LETTER APOSTROPHE
        "\u02b9",  # MODIFIER LETTER PRIME
        "\u02bb",  # MODIFIER LETTER TURNED COMMA
        "\u02bd",  # MODIFIER LETTER REVERSED COMMA
        "\u02be",  # MODIFIER LETTER RIGHT HALF RING
        "\u02bf",  # MODIFIER LETTER LEFT HALF RING
        "\u02c8",  # MODIFIER LETTER VERTICAL LINE
        "\u055a",  # ARMENIAN APOSTROPHE
        "\u2032",  # PRIME
        "\u2035",  # REVERSED PRIME
        "\uff07",  # FULLWIDTH APOSTROPHE
        "\u00b4",  # ACUTE ACCENT
    }
)
_PS_STRIP_CATEGORIES: frozenset[str] = frozenset({"Cf"})
_PS_SPACE_CATEGORIES: frozenset[str] = frozenset({"Cc", "Zl", "Zp"})


def _sanitise_ps_control_chars(text: str) -> str:
    """Remove format controls (Cf) and collapse control/line-break chars (Cc/Zl/Zp)."""
    out: list[str] = []
    prev_was_ctrl_space = False
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in _PS_STRIP_CATEGORIES:
            continue
        if cat in _PS_SPACE_CATEGORIES:
            if not prev_was_ctrl_space:
                out.append(" ")
                prev_was_ctrl_space = True
            continue
        out.append(ch)
        prev_was_ctrl_space = False
    return "".join(out).strip()


def ps_single_quote_escape(value: Any) -> str:
    """Safely escape any value for interpolation inside a PowerShell '...' literal."""
    text = "" if value is None else str(value)
    text = _sanitise_ps_control_chars(text)
    normalised = "".join("'" if ch in _PS_UNICODE_SINGLE_QUOTES else ch for ch in text)
    return normalised.replace("'", "''")


def ps_comment_escape(value: Any) -> str:
    """Safely escape any value for interpolation inside a PowerShell <# ... #> comment."""
    text = "" if value is None else str(value)
    text = _sanitise_ps_control_chars(text)
    while "#>" in text or "<#" in text:
        text = text.replace("#>", "# >").replace("<#", "< #")
    return text


def _slugify(value: str, max_len: int = 36) -> str:
    cleaned = _SLUG_RE.sub("-", value).strip("-")
    if not cleaned:
        return "subject"
    return cleaned[:max_len].rstrip("-")


def _create_jinja_env() -> Environment:
    templates_dir = Path(__file__).resolve().parent / "templates"
    env = Environment(
        loader=FileSystemLoader(str(templates_dir)),
        autoescape=False,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    env.filters["ps_escape"] = ps_single_quote_escape
    env.filters["ps_comment"] = ps_comment_escape
    env.filters["md_table_escape"] = md_table_escape
    return env


def load_audit_report(findings_path: Path) -> AuditReport:
    """Load and validate an AuditReport from a findings.json file."""
    if not findings_path.is_file():
        raise RemediationError(f"Findings file not found: '{findings_path}'")
    try:
        raw = findings_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RemediationError(f"Failed to read findings file '{findings_path}': {exc}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RemediationError(f"Malformed JSON in findings file '{findings_path}': {exc}") from exc
    try:
        return AuditReport.model_validate(payload)
    except ValidationError as exc:
        raise RemediationError(f"Invalid findings.json schema: {exc}") from exc


@dataclass(frozen=True)
class GeneratedScript:
    """Metadata for a single generated PowerShell 7 remediation script."""

    index: int
    finding: AuditFinding
    spec: RemediationSpec
    filename: str
    path: Path


@dataclass(frozen=True)
class RemediationResult:
    """Summary of all scripts and manifest written by generate_remediations."""

    report: AuditReport
    output_dir: Path
    dry_run: bool
    scripts: tuple[GeneratedScript, ...]
    manifest_path: Path


def _normalise_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def generate_remediations(
    findings_path: Path,
    out_dir: Path,
    *,
    dry_run: bool = True,
    rule_filter: str | None = None,
    packs: Sequence[str] | str | None = None,
) -> RemediationResult:
    """Generate per-finding PowerShell 7 remediation scripts and remediation-index.md."""
    report = load_audit_report(findings_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    env = _create_jinja_env()

    selected_findings = list(report.findings)
    if packs is not None:
        allowed_packs = set(parse_packs(packs))
        selected_findings = [
            f for f in selected_findings if pack_for_rule(f.rule_id) in allowed_packs
        ]
    if rule_filter is not None:
        wanted = rule_filter.strip().upper()
        selected_findings = [f for f in selected_findings if f.rule_id.upper() == wanted]

    generated: list[GeneratedScript] = []
    for idx, finding in enumerate(selected_findings, start=1):
        spec = REMEDIATION_SPECS.get(finding.remediation_id)
        if spec is None:
            raise RemediationError(
                f"No remediation template registered for '{finding.remediation_id}' "
                f"(finding {finding.finding_id})."
            )

        template = env.get_template(spec.template_name)
        subject_slug = _slugify(finding.subject_name)
        filename = f"{idx:02d}_{spec.remediation_id}_{spec.action_slug}_{subject_slug}.ps1"
        script_path = out_dir / filename

        # Pre-normalise common list/scalar evidence fields for templates
        ev = finding.evidence
        grant_ids = _normalise_list(ev.get("grant_ids") or ev.get("grant_id"))
        assignment_ids = _normalise_list(ev.get("assignment_ids"))
        credential_ids = _normalise_list(
            ev.get("credential_ids")
            or ev.get("expired_credential_ids")
            or ev.get("expiring_credential_ids")
        )
        bridge_principal_ids = _normalise_list(ev.get("bridge_principal_ids"))
        disabled_owner_ids = _normalise_list(ev.get("disabled_owner_ids"))
        reached_permissions = _normalise_list(ev.get("reached_permissions"))
        matched_scopes = _normalise_list(ev.get("matched_scopes"))
        tier0_roles = _normalise_list(ev.get("tier0_roles"))
        matched_permissions = _normalise_list(
            ev.get("matched_permissions") or ev.get("privileged_permissions")
        )
        delegation_chain = _normalise_list(ev.get("delegation_chain"))
        expiry_dates_utc = _normalise_list(ev.get("expiry_dates_utc"))
        nested_group_ids = _normalise_list(ev.get("nested_group_ids"))
        reached_privileges = _normalise_list(ev.get("reached_privileges"))
        risk_reasons = _normalise_list(ev.get("risk_reasons"))
        standing_roles = _normalise_list(ev.get("standing_roles"))
        weaknesses = _normalise_list(ev.get("weaknesses"))
        ca_gaps = _normalise_list(ev.get("gaps"))
        methods_registered = _normalise_list(ev.get("methods_registered"))
        phishable_methods = _normalise_list(ev.get("phishable_methods"))
        uncovered_service_principal_ids = _normalise_list(
            ev.get("uncovered_service_principal_ids")
        )

        rendered = template.render(
            report=report,
            finding=finding,
            spec=spec,
            dry_run=dry_run,
            as_of_iso=report.as_of_date.strftime("%Y-%m-%dT%H:%M:%SZ"),
            scopes_csv=", ".join(spec.required_scopes),
            scopes_ps_list=", ".join(f"'{s}'" for s in spec.required_scopes),
            modules_csv=", ".join(spec.required_modules),
            grant_ids=grant_ids,
            assignment_ids=assignment_ids,
            credential_ids=credential_ids,
            bridge_principal_ids=bridge_principal_ids,
            disabled_owner_ids=disabled_owner_ids,
            reached_permissions=reached_permissions,
            matched_scopes=matched_scopes,
            tier0_roles=tier0_roles,
            matched_permissions=matched_permissions,
            delegation_chain=delegation_chain,
            expiry_dates_utc=expiry_dates_utc,
            nested_group_ids=nested_group_ids,
            reached_privileges=reached_privileges,
            risk_reasons=risk_reasons,
            standing_roles=standing_roles,
            weaknesses=weaknesses,
            ca_gaps=ca_gaps,
            methods_registered=methods_registered,
            phishable_methods=phishable_methods,
            uncovered_service_principal_ids=uncovered_service_principal_ids,
            evidence=ev,
        )
        script_path.write_text(rendered, encoding="utf-8")
        generated.append(
            GeneratedScript(
                index=idx,
                finding=finding,
                spec=spec,
                filename=filename,
                path=script_path,
            )
        )

    manifest_template = env.get_template("remediation-index.md.j2")
    manifest_path = out_dir / "remediation-index.md"
    manifest_content = manifest_template.render(
        report=report,
        dry_run=dry_run,
        as_of_iso=report.as_of_date.strftime("%Y-%m-%dT%H:%M:%SZ"),
        scripts=generated,
    )
    manifest_path.write_text(manifest_content, encoding="utf-8")

    return RemediationResult(
        report=report,
        output_dir=out_dir,
        dry_run=dry_run,
        scripts=tuple(generated),
        manifest_path=manifest_path,
    )
