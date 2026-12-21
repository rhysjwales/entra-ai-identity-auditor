"""Sensitive Microsoft Graph permission and OAuth2 scope catalogue."""

TIER0_PERMISSIONS: frozenset[str] = frozenset(
    {
        "RoleManagement.ReadWrite.Directory",
        "AppRoleAssignment.ReadWrite.All",
        "Application.ReadWrite.All",
        "Directory.ReadWrite.All",
        "User.ReadWrite.All",
        "Group.ReadWrite.All",
        "Mail.ReadWrite",
        "Mail.Send",
        "Files.ReadWrite.All",
        "Sites.FullControl.All",
        "Policy.ReadWrite.ConditionalAccess",
        "DelegatedPermissionGrant.ReadWrite.All",
        "ServicePrincipalEndpoint.ReadWrite.All",
    }
)

TIER1_PERMISSIONS: frozenset[str] = frozenset(
    {
        "Mail.Read",
        "Files.Read.All",
        "Sites.Read.All",
        "Directory.Read.All",
        "AuditLog.Read.All",
        "Chat.Read.All",
        "ChannelMessage.Read.All",
        "UserAuthenticationMethod.ReadWrite.All",
    }
)

SENSITIVE_PERMISSIONS: frozenset[str] = TIER0_PERMISSIONS | TIER1_PERMISSIONS

MULTI_TENANT_AUDIENCES: frozenset[str] = frozenset(
    {
        "AzureADMultipleOrgs",
        "AzureADandPersonalMicrosoftAccount",
    }
)

# Privileged Microsoft Entra directory roles (Tier 0 / high-impact)
TIER0_DIRECTORY_ROLES: frozenset[str] = frozenset(
    {
        "Global Administrator",
        "Privileged Role Administrator",
        "Privileged Authentication Administrator",
        "Application Administrator",
        "Cloud Application Administrator",
        "Hybrid Identity Administrator",
        "Conditional Access Administrator",
        "Security Administrator",
        "Exchange Administrator",
        "SharePoint Administrator",
        "User Administrator",
        "Authentication Policy Administrator",
    }
)

STANDING_RESTRICTED_ROLES: frozenset[str] = frozenset(
    {
        "Global Administrator",
        "Privileged Role Administrator",
        "Application Administrator",
        "Cloud Application Administrator",
    }
)

SENSITIVE_APP_TAGS: frozenset[str] = frozenset(
    {
        "ResourceApi",
        "SensitiveApp",
        "PrivilegedApp",
        "Tier0App",
    }
)


def is_tier0(permission: str) -> bool:
    """Return True if the role or scope is classified as Tier 0 (critical)."""
    return permission in TIER0_PERMISSIONS


def is_sensitive(permission: str) -> bool:
    """Return True if the role or scope is classified as Tier 0 or Tier 1."""
    return permission in SENSITIVE_PERMISSIONS


def is_privileged_directory_role(role_name: str) -> bool:
    """Return True if the Entra directory role is classified as privileged."""
    return role_name in TIER0_DIRECTORY_ROLES


def is_standing_restricted_role(role_name: str) -> bool:
    """Return True if standing active assignment to this role triggers PIM-001."""
    return role_name in STANDING_RESTRICTED_ROLES
