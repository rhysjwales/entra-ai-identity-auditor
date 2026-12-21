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


def is_tier0(permission: str) -> bool:
    """Return True if the role or scope is classified as Tier 0 (critical)."""
    return permission in TIER0_PERMISSIONS


def is_sensitive(permission: str) -> bool:
    """Return True if the role or scope is classified as Tier 0 or Tier 1."""
    return permission in SENSITIVE_PERMISSIONS
