"""Shared enumerations for Entra AI identity models and threat rules."""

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
    SECURITY_GROUP = "SecurityGroup"
    DIRECTORY_ROLE = "DirectoryRole"
    CONDITIONAL_ACCESS_POLICY = "ConditionalAccessPolicy"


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
    MEMBER_OF = "MEMBER_OF"
    HAS_DIRECTORY_ROLE = "HAS_DIRECTORY_ROLE"
    ELIGIBLE_FOR_ROLE = "ELIGIBLE_FOR_ROLE"
    EXCLUDED_FROM_CA = "EXCLUDED_FROM_CA"


class RiskCategory(StrEnum):
    AGENT_DELEGATION = "Agent & Delegation Escalation"
    PRIVILEGE_CONSENT = "Privilege & OAuth Consent"
    LIFECYCLE_OWNERSHIP = "Lifecycle & Ownership"
    CREDENTIAL_HYGIENE = "Credential Hygiene"
    GROUP_HYBRID_GOVERNANCE = "Groups & Hybrid Governance"
    PRIVILEGED_ACCESS_PIM = "Privileged Access & PIM"
    CONDITIONAL_ACCESS_AUTH = "Conditional Access & Auth Hygiene"


class RoleAssignmentKind(StrEnum):
    ACTIVE = "active"
    ELIGIBLE = "eligible"


class ConditionalAccessState(StrEnum):
    ENABLED = "enabled"
    DISABLED = "disabled"
    REPORT_ONLY = "enabledForReportingButNotEnforced"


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


class CheckStatus(StrEnum):
    TRIGGERED = "TRIGGERED"
    PASSED = "PASSED"
    NOT_EVALUATED = "NOT_EVALUATED"


class NotEvaluatedReason(StrEnum):
    LICENCE_REQUIRED = "licence_required"
    TELEMETRY_UNAVAILABLE = "telemetry_unavailable"
    PERMISSION_MISSING = "permission_missing"
    PACK_DISABLED = "pack_disabled"
