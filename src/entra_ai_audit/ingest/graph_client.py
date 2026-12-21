"""Optional read-only Microsoft Graph ingestion client for Stage 3."""

import base64
import importlib
import json
import os
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from entra_ai_audit.ingest.normalise import coerce_text, parse_iso_datetime
from entra_ai_audit.models.entities import (
    AgentBlueprint,
    Credential,
    HumanUser,
    ManagedIdentity,
    ServicePrincipal,
    ensure_utc,
)
from entra_ai_audit.models.enums import (
    ConsentType,
    CredentialType,
    ManagedIdentityType,
    PrincipalType,
    TrustTier,
)
from entra_ai_audit.models.permissions import AppRoleAssignment, OAuth2PermissionGrant
from entra_ai_audit.models.snapshot import TenantMetadata, TenantSnapshot

GRAPH_V1_BASE: str = "https://graph.microsoft.com/v1.0"
GRAPH_BETA_BASE: str = "https://graph.microsoft.com/beta"
GRAPH_ALLOWED_HOST: str = "graph.microsoft.com"

READ_ONLY_SCOPES: tuple[str, ...] = (
    "Application.Read.All",
    "Directory.Read.All",
    "AuditLog.Read.All",
    "DelegatedPermissionGrant.Read.All",
)

CLIENT_CREDENTIALS_SCOPES: tuple[str, ...] = ("https://graph.microsoft.com/.default",)

ALLOWED_AUTH_MODES: frozenset[str] = frozenset({"device-code", "interactive", "client-credentials"})

# Microsoft Graph Command Line Tools public client ID (used if --client-id is omitted in delegated modes)
DEFAULT_PUBLIC_CLIENT_ID: str = "14d82eec-204b-4c2f-b7e8-296a70dab67e"

GRAPH_INSTALL_HINT: str = 'pip install "entra-ai-identity-auditor[graph]"'

_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 503, 504})
_GRAPH_SCOPE_PREFIX: str = "https://graph.microsoft.com/"

# Strict allowlist of approved read-only Microsoft Graph scopes and standard
# OIDC delegated scopes. Any scope or app role not on this allowlist is treated
# as a write or broad permission under --strict-readonly.
APPROVED_READ_ONLY_SCOPES: frozenset[str] = frozenset(
    {
        # Standard OIDC and basic sign-in scopes
        "openid",
        "profile",
        "email",
        "offline_access",
        "user.read",
        # Core NHI and directory read-only scopes
        "application.read.all",
        "directory.read.all",
        "auditlog.read.all",
        "delegatedpermissiongrant.read.all",
        "user.read.all",
        "user.readbasic.all",
        "domain.read.all",
        "organization.read.all",
        # Group and membership read-only scopes
        "group.read.all",
        "groupmember.read.all",
        # Role management and PIM read-only scopes
        "rolemanagement.read.directory",
        "rolemanagement.read.all",
        "rolemanagementpolicy.read.directory",
        "roleassignmentschedule.read.directory",
        "roleeligibilityschedule.read.directory",
        "privilegedaccess.read.azureadgroup",
        "privilegedeligibilityschedule.read.azureadgroup",
        "privilegedassignmentschedule.read.azureadgroup",
        # Policy and authentication method read-only scopes
        "policy.read.all",
        "policy.read.authenticationmethod",
        "policy.read.conditionalaccess",
        "policy.read.permissiongrant",
        "policy.read.crosstenantaccess",
        "userauthenticationmethod.read.all",
        # Identity protection and reporting read-only scopes
        "identityriskyuser.read.all",
        "identityriskyserviceprincipal.read.all",
        "reports.read.all",
        "securityevents.read.all",
    }
)

_ENTRA_P2_SERVICE_PLANS: frozenset[str] = frozenset(
    {
        "AAD_PREMIUM_P2",
        "AAD_PREMIUM_P2_GOV",
    }
)
_ENTRA_P2_SKU_PARTS: frozenset[str] = frozenset(
    {
        "AAD_PREMIUM_P2",
        "EMSPREMIUM",
        "SPE_E5",
        "IDENTITY_THREAT_PROTECTION",
        "MICROSOFT_ENTRA_SUITE",
    }
)
_WORKLOAD_ID_SERVICE_PLANS: frozenset[str] = frozenset(
    {
        "AAD_WORKLOAD_IDENTITIES",
        "WORKLOAD_IDENTITIES_P1",
        "WORKLOAD_IDENTITIES_P2",
    }
)


class GraphError(Exception):
    """Base exception for Microsoft Graph ingestion."""


class GraphDependencyError(GraphError):
    """Raised when optional [graph] dependencies (httpx, msal) are not installed."""


class GraphAuthError(GraphError):
    """Raised when MSAL authentication fails or configuration is invalid."""


class GraphPermissionGuardrailError(GraphError):
    """Raised when an access token contains write scopes under --strict-readonly."""


class GraphRequestError(GraphError):
    """Raised when a Microsoft Graph HTTP request fails unrecoverably."""


def _import_httpx() -> Any:
    try:
        return importlib.import_module("httpx")
    except ImportError as exc:
        raise GraphDependencyError(
            f"Optional Microsoft Graph dependencies are not installed. "
            f"Install with: {GRAPH_INSTALL_HINT}"
        ) from exc


def _import_msal() -> Any:
    try:
        return importlib.import_module("msal")
    except ImportError as exc:
        raise GraphDependencyError(
            f"Optional Microsoft Graph dependencies are not installed. "
            f"Install with: {GRAPH_INSTALL_HINT}"
        ) from exc


def _parse_iso_datetime(value: Any) -> datetime | None:
    return parse_iso_datetime(value)


def _credential_list(raw_entity: dict[str, Any], field_name: str) -> list[Any]:
    raw_value = raw_entity.get(field_name)
    return raw_value if isinstance(raw_value, list) else []


def decode_jwt_claims(access_token: str) -> dict[str, Any]:
    """Decode JWT payload claims locally without verifying signature or logging token."""
    parts = access_token.split(".")
    if len(parts) < 2:
        raise GraphAuthError("Access token is not a valid JWT structure.")
    payload_segment = parts[1]
    padding = "=" * (-len(payload_segment) % 4)
    try:
        decoded_bytes = base64.urlsafe_b64decode(f"{payload_segment}{padding}".encode("ascii"))
        claims = json.loads(decoded_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GraphAuthError("Unable to decode JWT payload claims locally.") from exc
    if not isinstance(claims, dict):
        raise GraphAuthError("Decoded JWT payload is not a JSON object.")
    return claims


def extract_token_scopes(access_token: str) -> tuple[str, ...]:
    """Extract sorted unique scope/role strings from JWT `scp` and `roles` claims."""
    claims = decode_jwt_claims(access_token)
    found: set[str] = set()

    raw_scp = claims.get("scp")
    if isinstance(raw_scp, str):
        for scope in raw_scp.split():
            cleaned = scope.strip()
            if cleaned:
                found.add(cleaned)

    raw_roles = claims.get("roles")
    if isinstance(raw_roles, list):
        for role in raw_roles:
            if isinstance(role, str) and role.strip():
                found.add(role.strip())

    return tuple(sorted(found))


def is_write_or_broad_scope(scope: str) -> bool:
    """Return True if a Microsoft Graph scope or app role is not strictly approved read-only."""
    low = scope.strip().lower()
    if not low:
        return False
    if low.startswith(_GRAPH_SCOPE_PREFIX):
        low = low[len(_GRAPH_SCOPE_PREFIX) :]
    return low not in APPROVED_READ_ONLY_SCOPES


def validate_readonly_token(
    access_token: str,
    *,
    strict_readonly: bool = True,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Inspect token `scp`/`roles` claims locally and enforce read-only guardrail.

    Returns ``(granted_scopes, write_scopes)``. Never includes the raw token in
    exceptions or return values.
    """
    granted = extract_token_scopes(access_token)
    offending = tuple(scope for scope in granted if is_write_or_broad_scope(scope))
    if offending and strict_readonly:
        raise GraphPermissionGuardrailError(
            "Strict read-only guardrail triggered: access token contains write or "
            f"management permission(s): {', '.join(offending)}. "
            "Use a strictly read-only app registration or pass --allow-broad-token to override."
        )
    return granted, offending


def _load_pem_client_credential(cert_path: Path) -> dict[str, Any]:
    """Load private key and X.509 SHA-1 thumbprint from a PEM certificate file."""
    if not cert_path.is_file():
        raise GraphAuthError(f"Certificate PEM file not found: '{cert_path}'")
    try:
        pem_bytes = cert_path.read_bytes()
        pem_text = pem_bytes.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise GraphAuthError(f"Failed to read certificate PEM '{cert_path}': {exc}") from exc

    try:
        x509 = importlib.import_module("cryptography.x509")
        hashes = importlib.import_module("cryptography.hazmat.primitives.hashes")
        cert = x509.load_pem_x509_certificate(pem_bytes)
        thumbprint = cert.fingerprint(hashes.SHA1()).hex().upper()
    except Exception as exc:
        raise GraphAuthError(f"Unable to parse X.509 certificate in '{cert_path}': {exc}") from exc

    return {
        "private_key": pem_text,
        "thumbprint": thumbprint,
    }


def acquire_access_token(
    *,
    tenant_id: str,
    auth_mode: str = "device-code",
    client_id: str | None = None,
    cert_path: Path | None = None,
    strict_readonly: bool = True,
    device_flow_callback: Callable[[str], None] | None = None,
) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    """Acquire a Microsoft Graph access token via MSAL using strictly read-only scopes.

    Returns ``(access_token, granted_scopes, write_scopes)``.
    """
    if auth_mode not in ALLOWED_AUTH_MODES:
        raise GraphAuthError(
            f"Unsupported --auth-mode '{auth_mode}'. "
            f"Valid options: {', '.join(sorted(ALLOWED_AUTH_MODES))}."
        )

    msal = _import_msal()
    authority = f"https://login.microsoftonline.com/{tenant_id}"

    result: dict[str, Any] | None
    if auth_mode in {"device-code", "interactive"}:
        effective_client_id = client_id or DEFAULT_PUBLIC_CLIENT_ID
        public_app = msal.PublicClientApplication(
            client_id=effective_client_id,
            authority=authority,
        )
        requested_scopes = list(READ_ONLY_SCOPES)
        if auth_mode == "device-code":
            flow = public_app.initiate_device_flow(scopes=requested_scopes)
            if "user_code" not in flow:
                desc = flow.get("error_description") or flow.get("error") or "Unknown flow error"
                raise GraphAuthError(f"Failed to initiate device-code flow: {desc}")
            message = str(flow.get("message", ""))
            if device_flow_callback is not None and message:
                device_flow_callback(message)
            result = public_app.acquire_token_by_device_flow(flow)
        else:
            result = public_app.acquire_token_interactive(scopes=requested_scopes)
    else:
        if not client_id:
            raise GraphAuthError(
                "--client-id is required when using --auth-mode client-credentials."
            )
        credential: str | dict[str, Any]
        if cert_path is not None:
            credential = _load_pem_client_credential(cert_path)
        else:
            env_secret = os.environ.get("ENTRA_AUDIT_CLIENT_SECRET", "").strip()
            if not env_secret:
                raise GraphAuthError(
                    "Client credentials auth requires --cert-path <pem> or the "
                    "ENTRA_AUDIT_CLIENT_SECRET environment variable."
                )
            credential = env_secret
        confidential_app = msal.ConfidentialClientApplication(
            client_id=client_id,
            authority=authority,
            client_credential=credential,
        )
        result = confidential_app.acquire_token_for_client(scopes=list(CLIENT_CREDENTIALS_SCOPES))

    if not isinstance(result, dict) or "access_token" not in result:
        err_msg = (
            result.get("error_description") or result.get("error") or "Authentication failed."
            if isinstance(result, dict)
            else "Authentication returned an empty response."
        )
        raise GraphAuthError(f"Microsoft Graph authentication failed: {err_msg}")

    access_token = str(result["access_token"])
    granted, offending = validate_readonly_token(access_token, strict_readonly=strict_readonly)
    return access_token, granted, offending


def _extract_credentials(raw_entity: dict[str, Any]) -> list[Credential]:
    creds: list[Credential] = []
    for raw_secret in _credential_list(raw_entity, "passwordCredentials"):
        if not isinstance(raw_secret, dict):
            continue
        start_dt = _parse_iso_datetime(raw_secret.get("startDateTime"))
        end_dt = _parse_iso_datetime(raw_secret.get("endDateTime"))
        key_id = coerce_text(raw_secret.get("keyId"))
        custom_key = raw_secret.get("customKeyIdentifier")
        if key_id and start_dt and end_dt and end_dt > start_dt:
            creds.append(
                Credential(
                    key_id=key_id,
                    display_name=coerce_text(raw_secret.get("displayName")),
                    credential_type=CredentialType.SECRET,
                    start_date_time=start_dt,
                    end_date_time=end_dt,
                    custom_key_identifier=custom_key if isinstance(custom_key, str) else None,
                )
            )
    for raw_key in _credential_list(raw_entity, "keyCredentials"):
        if not isinstance(raw_key, dict):
            continue
        start_dt = _parse_iso_datetime(raw_key.get("startDateTime"))
        end_dt = _parse_iso_datetime(raw_key.get("endDateTime"))
        key_id = coerce_text(raw_key.get("keyId"))
        custom_key = raw_key.get("customKeyIdentifier")
        if key_id and start_dt and end_dt and end_dt > start_dt:
            creds.append(
                Credential(
                    key_id=key_id,
                    display_name=coerce_text(raw_key.get("displayName")),
                    credential_type=CredentialType.CERTIFICATE,
                    start_date_time=start_dt,
                    end_date_time=end_dt,
                    custom_key_identifier=custom_key if isinstance(custom_key, str) else None,
                )
            )
    return creds


def _dedupe_credentials(creds: list[Credential]) -> tuple[Credential, ...]:
    by_key: dict[str, Credential] = {}
    for cred in creds:
        by_key.setdefault(cred.key_id, cred)
    return tuple(sorted(by_key.values(), key=lambda c: c.key_id))


def _clamp_retry_after(header_value: str | None) -> float | None:
    if not header_value:
        return None
    try:
        parsed = float(header_value.strip())
    except ValueError:
        return None
    return max(1.0, min(120.0, parsed))


class ReadOnlyGraphClient:
    """Strictly read-only Microsoft Graph REST client with pagination and backoff."""

    def __init__(
        self,
        *,
        access_token: str,
        strict_readonly: bool = True,
        max_pages: int = 500,
        max_retries: int = 5,
        timeout_seconds: float = 30.0,
        transport: Any | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        self._httpx = _import_httpx()
        self.granted_scopes, self.write_scopes = validate_readonly_token(
            access_token,
            strict_readonly=strict_readonly,
        )
        self.max_pages = max_pages
        self.max_retries = max_retries
        self._sleep = sleep_fn if sleep_fn is not None else time.sleep
        self.warnings: list[str] = []
        if self.write_scopes:
            self.warnings.append(
                "Proceeding with --allow-broad-token despite write permission(s) on token: "
                f"{', '.join(self.write_scopes)}."
            )

        client_kwargs: dict[str, Any] = {
            "timeout": timeout_seconds,
            "follow_redirects": False,
            "headers": {
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
            },
        }
        if transport is not None:
            client_kwargs["transport"] = transport
        self._client: Any = self._httpx.Client(**client_kwargs)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "ReadOnlyGraphClient":
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def _validate_graph_url(self, url: str) -> None:
        parsed = urlparse(url)
        if parsed.scheme != "https" or parsed.netloc.lower() != GRAPH_ALLOWED_HOST:
            raise GraphRequestError(f"Refusing to follow non-Graph URL host '{parsed.netloc}'.")

    def _get_json_with_status(
        self,
        url: str,
        *,
        allow_graceful_statuses: frozenset[int] = frozenset(),
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[dict[str, Any] | None, int]:
        """Issue a GET request and return ``(payload_or_none, status_code)``."""
        self._validate_graph_url(url)

        for attempt in range(self.max_retries + 1):
            try:
                if extra_headers:
                    response = self._client.get(url, headers=extra_headers)
                else:
                    response = self._client.get(url)
            except Exception as exc:
                if attempt >= self.max_retries:
                    raise GraphRequestError(
                        f"Network error calling Microsoft Graph '{url}': {exc}"
                    ) from exc
                delay = min(60.0, float(2.0 * (2**attempt)))
                self._sleep(delay)
                continue

            status = int(response.status_code)
            if status in allow_graceful_statuses:
                self.warnings.append(
                    f"Optional Microsoft Graph endpoint returned HTTP {status} "
                    f"({urlparse(url).path}); degrading gracefully."
                )
                return None, status

            if status in _RETRYABLE_STATUS_CODES:
                if attempt >= self.max_retries:
                    raise GraphRequestError(
                        f"Microsoft Graph request throttled/unavailable (HTTP {status}) "
                        f"after {self.max_retries} retries: {urlparse(url).path}"
                    )
                retry_after = _clamp_retry_after(response.headers.get("Retry-After"))
                delay = (
                    retry_after if retry_after is not None else min(60.0, float(2.0 * (2**attempt)))
                )
                self._sleep(delay)
                continue

            if status < 200 or status >= 300:
                raise GraphRequestError(
                    f"Microsoft Graph request failed with HTTP {status} on {urlparse(url).path}."
                )

            payload = response.json()
            if not isinstance(payload, dict):
                raise GraphRequestError(
                    f"Unexpected non-object JSON payload from {urlparse(url).path}."
                )
            return payload, status

        raise GraphRequestError(f"Exceeded retry budget for {urlparse(url).path}.")

    def get_json(
        self,
        url: str,
        *,
        allow_graceful_statuses: frozenset[int] = frozenset(),
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any] | None:
        """Issue a GET request with 429/503/504 Retry-After and exponential backoff."""
        payload, _status = self._get_json_with_status(
            url,
            allow_graceful_statuses=allow_graceful_statuses,
            extra_headers=extra_headers,
        )
        return payload

    def _get_paginated_with_status(
        self,
        url: str,
        *,
        allow_graceful_statuses: frozenset[int] = frozenset(),
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[list[dict[str, Any]], str]:
        """Collect all pages and return ``(items, status_label)``."""
        items: list[dict[str, Any]] = []
        next_url: str | None = url
        pages = 0
        truncated = False

        while next_url is not None:
            if pages >= self.max_pages:
                self.warnings.append(
                    f"Reached --max-pages limit ({self.max_pages}) while paginating "
                    f"{urlparse(url).path}; remaining pages were not fetched."
                )
                truncated = True
                break
            payload, status = self._get_json_with_status(
                next_url,
                allow_graceful_statuses=allow_graceful_statuses,
                extra_headers=extra_headers,
            )
            if payload is None:
                return [], f"http_{status}"
            page_items = payload.get("value")
            if isinstance(page_items, list):
                items.extend(item for item in page_items if isinstance(item, dict))
            raw_next = payload.get("@odata.nextLink")
            next_url = str(raw_next) if isinstance(raw_next, str) and raw_next.strip() else None
            pages += 1

        return items, ("truncated" if truncated else "collected")

    def get_paginated(
        self,
        url: str,
        *,
        allow_graceful_statuses: frozenset[int] = frozenset(),
        extra_headers: dict[str, str] | None = None,
    ) -> list[dict[str, Any]]:
        """Collect all pages from a Microsoft Graph collection via @odata.nextLink."""
        items, _status = self._get_paginated_with_status(
            url,
            allow_graceful_statuses=allow_graceful_statuses,
            extra_headers=extra_headers,
        )
        return items

    @staticmethod
    def _detect_licence_flags(raw_skus: list[dict[str, Any]]) -> tuple[bool, bool]:
        """Detect Entra ID P2 and Workload Identities Premium from subscribedSkus."""
        p2_enabled = False
        workload_id_enabled = False
        for sku in raw_skus:
            part = str(sku.get("skuPartNumber") or "").upper()
            capability = str(sku.get("capabilityStatus") or "Enabled")
            if capability not in {"Enabled", "Warning"}:
                continue
            if part in _ENTRA_P2_SKU_PARTS:
                p2_enabled = True
            if "WORKLOAD_IDENTIT" in part or "ENTRA_WORKLOAD_ID" in part:
                workload_id_enabled = True
            for plan in sku.get("servicePlans") or []:
                if not isinstance(plan, dict):
                    continue
                if str(plan.get("provisioningStatus") or "") != "Success":
                    continue
                plan_name = str(plan.get("servicePlanName") or "").upper()
                if plan_name in _ENTRA_P2_SERVICE_PLANS:
                    p2_enabled = True
                if plan_name in _WORKLOAD_ID_SERVICE_PLANS or "WORKLOAD_IDENTIT" in plan_name:
                    workload_id_enabled = True
        return p2_enabled, workload_id_enabled

    def collect_snapshot(self, *, as_of_date: datetime | None = None) -> TenantSnapshot:
        """Collect read-only Entra ID data and normalise into a TenantSnapshot."""
        collection_ts = ensure_utc(as_of_date) if as_of_date is not None else datetime.now(UTC)
        assert collection_ts is not None
        collection_ts = collection_ts.replace(microsecond=0)
        collection_status: dict[str, str] = {}

        # 1. Tenant metadata
        orgs, org_status = self._get_paginated_with_status(
            f"{GRAPH_V1_BASE}/organization?$select=id,displayName,verifiedDomains"
        )
        collection_status["organization"] = org_status
        org = orgs[0] if orgs else {}
        tenant_id = coerce_text(org.get("id"), "00000000-0000-4000-8000-000000000000")
        tenant_name = coerce_text(org.get("displayName"), "Unknown Entra Tenant")
        primary_domain = "unknown.example"
        verified_domains = org.get("verifiedDomains") or []
        if isinstance(verified_domains, list):
            for dom in verified_domains:
                if isinstance(dom, dict) and dom.get("isDefault") and dom.get("name"):
                    primary_domain = str(dom["name"])
                    break
            else:
                for dom in verified_domains:
                    if isinstance(dom, dict) and dom.get("name"):
                        primary_domain = str(dom["name"])
                        break

        # 1b. Passive tenant licence detection via subscribedSkus (graceful on 403/404)
        raw_skus, skus_status = self._get_paginated_with_status(
            f"{GRAPH_V1_BASE}/subscribedSkus?$select=skuPartNumber,capabilityStatus,servicePlans",
            allow_graceful_statuses=frozenset({403, 404}),
        )
        entra_p2_enabled: bool | None = None
        workload_id_premium_enabled: bool | None = None
        if skus_status in {"collected", "truncated"}:
            collection_status["subscribed_skus"] = skus_status
            entra_p2_enabled, workload_id_premium_enabled = self._detect_licence_flags(raw_skus)
        else:
            collection_status["subscribed_skus"] = "unavailable"

        # 2. Privileged directory role memberships
        user_roles: dict[str, list[str]] = {}
        raw_roles, roles_status = self._get_paginated_with_status(
            f"{GRAPH_V1_BASE}/directoryRoles?$expand=members($select=id)",
            allow_graceful_statuses=frozenset({403, 404}),
        )
        collection_status["directory_roles"] = (
            roles_status if roles_status in {"collected", "truncated"} else "unavailable"
        )
        for role in raw_roles:
            role_name = str(role.get("displayName") or "").strip()
            if not role_name:
                continue
            for member in role.get("members") or []:
                if isinstance(member, dict) and member.get("id"):
                    user_roles.setdefault(str(member["id"]), []).append(role_name)

        # 3. Users (with graceful fallback when tenant lacks P1/P2 signInActivity licence)
        users_url = (
            f"{GRAPH_V1_BASE}/users?"
            "$select=id,userPrincipalName,displayName,accountEnabled,department,signInActivity"
            "&$top=999"
        )
        raw_users, users_status = self._get_paginated_with_status(
            users_url,
            allow_graceful_statuses=frozenset({400, 403}),
        )
        if users_status not in {"collected", "truncated"}:
            raw_users, users_status = self._get_paginated_with_status(
                f"{GRAPH_V1_BASE}/users?"
                "$select=id,userPrincipalName,displayName,accountEnabled,department&$top=999"
            )
            collection_status["users"] = f"{users_status}_no_signin_activity"
        else:
            collection_status["users"] = users_status

        users: list[HumanUser] = []
        seen_ids: set[str] = set()
        for u in raw_users:
            uid = coerce_text(u.get("id"))
            upn = coerce_text(u.get("userPrincipalName"))
            display_name = coerce_text(u.get("displayName"), upn or uid)
            if not uid or len(upn) < 3 or uid in seen_ids:
                continue
            seen_ids.add(uid)
            roles = tuple(sorted(set(user_roles.get(uid, ()))))
            sign_in_activity = u.get("signInActivity")
            last_sign_in = None
            if isinstance(sign_in_activity, dict):
                last_sign_in = _parse_iso_datetime(
                    sign_in_activity.get("lastSignInDateTime")
                    or sign_in_activity.get("lastNonInteractiveSignInDateTime")
                )
            users.append(
                HumanUser(
                    id=uid,
                    user_principal_name=upn,
                    display_name=display_name,
                    account_enabled=bool(u.get("accountEnabled", True)),
                    is_privileged=len(roles) > 0,
                    directory_roles=roles,
                    department=coerce_text(u.get("department")),
                    last_sign_in_date_time=last_sign_in,
                )
            )

        # 4. Applications (for credential merging onto local service principals)
        raw_apps, apps_status = self._get_paginated_with_status(
            f"{GRAPH_V1_BASE}/applications?"
            "$select=id,appId,passwordCredentials,keyCredentials,signInAudience&$top=999",
            allow_graceful_statuses=frozenset({403, 404}),
        )
        collection_status["applications"] = (
            apps_status if apps_status in {"collected", "truncated"} else "unavailable"
        )
        app_by_app_id: dict[str, dict[str, Any]] = {}
        for app_obj in raw_apps:
            app_id = str(app_obj.get("appId") or "").strip()
            if app_id:
                app_by_app_id[app_id] = app_obj

        # 5. Beta service principal sign-in activity (graceful on 403/404)
        sp_last_signin_by_app_id: dict[str, datetime] = {}
        raw_sp_activity, sp_activity_status = self._get_paginated_with_status(
            f"{GRAPH_BETA_BASE}/reports/servicePrincipalSignInActivities?$top=999",
            allow_graceful_statuses=frozenset({403, 404}),
        )
        sign_in_telemetry_available = sp_activity_status in {"collected", "truncated"}
        if sign_in_telemetry_available:
            collection_status["sp_sign_in_activities"] = sp_activity_status
        else:
            collection_status["sp_sign_in_activities"] = "telemetry_unavailable"

        for activity in raw_sp_activity:
            app_id = str(activity.get("appId") or "").strip()
            last_act = activity.get("lastSignInActivity")
            if app_id and isinstance(last_act, dict):
                ts = _parse_iso_datetime(last_act.get("lastSignInDateTime"))
                if ts is not None:
                    sp_last_signin_by_app_id[app_id] = ts

        # 6. Beta Entra Agent ID / Agent Blueprints (with $expand=owners,sponsors and fallback)
        agent_headers = {"ConsistencyLevel": "eventual"}
        raw_agents, agent_status = self._get_paginated_with_status(
            f"{GRAPH_BETA_BASE}/servicePrincipals?"
            "$filter=isof('microsoft.graph.agentIdentity')"
            "&$expand=owners,sponsors&$count=true&$top=999",
            allow_graceful_statuses=frozenset({400, 403, 404, 501}),
            extra_headers=agent_headers,
        )
        if agent_status in {"http_400", "http_501"}:
            self.warnings.append(
                "Beta agent identity query with $expand=owners,sponsors failed; "
                "retrying without $expand (owners and sponsors may be omitted)."
            )
            raw_agents, fallback_status = self._get_paginated_with_status(
                f"{GRAPH_BETA_BASE}/servicePrincipals?"
                "$filter=isof('microsoft.graph.agentIdentity')&$count=true&$top=999",
                allow_graceful_statuses=frozenset({400, 403, 404, 501}),
                extra_headers=agent_headers,
            )
            if fallback_status in {"collected", "truncated"}:
                collection_status["agent_identities"] = "degraded_no_expand"
            else:
                collection_status["agent_identities"] = "unavailable"
        elif agent_status in {"collected", "truncated"}:
            collection_status["agent_identities"] = agent_status
        else:
            collection_status["agent_identities"] = "unavailable"

        agent_ids: set[str] = set()
        agent_blueprints: list[AgentBlueprint] = []
        for ag in raw_agents:
            ag_id = str(ag.get("id") or "").strip()
            if not ag_id or ag_id in seen_ids:
                continue
            seen_ids.add(ag_id)
            agent_ids.add(ag_id)
            app_id = str(ag.get("appId") or ag_id)
            verified_pub = ag.get("verifiedPublisher")
            is_verified = isinstance(verified_pub, dict) and bool(
                verified_pub.get("verifiedPublisherId")
            )
            owners = tuple(
                sorted(
                    str(o["id"])
                    for o in (ag.get("owners") or [])
                    if isinstance(o, dict) and o.get("id")
                )
            )
            sponsors = tuple(
                sorted(
                    str(s["id"])
                    for s in (ag.get("sponsors") or [])
                    if isinstance(s, dict) and s.get("id")
                )
            )
            creds = _extract_credentials(ag)
            if app_id in app_by_app_id:
                creds.extend(_extract_credentials(app_by_app_id[app_id]))
            agent_blueprints.append(
                AgentBlueprint(
                    id=ag_id,
                    blueprint_id=str(ag.get("agentIdentityBlueprintId") or ag_id),
                    app_id=app_id,
                    display_name=coerce_text(ag.get("displayName"), ag_id),
                    publisher_verified=is_verified,
                    trust_tier=TrustTier.VERIFIED if is_verified else TrustTier.UNVERIFIED,
                    parent_principal_id=(
                        str(ag["parentPrincipalId"]) if ag.get("parentPrincipalId") else None
                    ),
                    delegated_from_blueprint_id=(
                        str(ag["delegatedFromBlueprintId"])
                        if ag.get("delegatedFromBlueprintId")
                        else None
                    ),
                    sponsor_user_ids=sponsors,
                    owner_ids=owners,
                    autonomous_execution=bool(ag.get("autonomousExecution", False)),
                    credentials=_dedupe_credentials(creds),
                    account_enabled=bool(ag.get("accountEnabled", True)),
                    created_date_time=_parse_iso_datetime(ag.get("createdDateTime")),
                    last_sign_in_date_time=sp_last_signin_by_app_id.get(app_id),
                )
            )

        # 7. Service Principals and Managed Identities
        raw_sps, sps_status = self._get_paginated_with_status(
            f"{GRAPH_V1_BASE}/servicePrincipals?"
            "$select=id,appId,displayName,servicePrincipalType,accountEnabled,"
            "verifiedPublisher,appOwnerOrganizationId,tags,passwordCredentials,"
            "keyCredentials,signInAudience,createdDateTime,appRoles,alternativeNames"
            "&$expand=owners($select=id)&$top=999"
        )
        collection_status["service_principals"] = sps_status

        # Build appRoleId -> appRoleValue lookup from resource service principals
        app_role_lookup: dict[tuple[str, str], str] = {}
        for sp in raw_sps:
            sp_id = str(sp.get("id") or "").strip()
            for role_def in sp.get("appRoles") or []:
                if isinstance(role_def, dict) and role_def.get("id") and role_def.get("value"):
                    app_role_lookup[(sp_id, str(role_def["id"]))] = str(role_def["value"])

        service_principals: list[ServicePrincipal] = []
        managed_identities: list[ManagedIdentity] = []
        principal_type_by_id: dict[str, PrincipalType] = {
            bp.id: PrincipalType.AGENT_BLUEPRINT for bp in agent_blueprints
        }

        for sp in raw_sps:
            sp_id = str(sp.get("id") or "").strip()
            if not sp_id or sp_id in agent_ids or sp_id in seen_ids:
                continue
            seen_ids.add(sp_id)

            app_id = str(sp.get("appId") or sp_id)
            display_name = coerce_text(sp.get("displayName"), app_id)
            sp_type = str(sp.get("servicePrincipalType") or "Application")
            owner_ids = tuple(
                sorted(
                    str(o["id"])
                    for o in (sp.get("owners") or [])
                    if isinstance(o, dict) and o.get("id")
                )
            )
            created_dt = _parse_iso_datetime(sp.get("createdDateTime"))
            last_signin = sp_last_signin_by_app_id.get(app_id)

            if sp_type == "ManagedIdentity":
                alt_names = sp.get("alternativeNames") or []
                resource_id = f"/managedIdentities/{sp_id}"
                is_user_assigned = False
                if isinstance(alt_names, list):
                    for alt in alt_names:
                        if isinstance(alt, str) and alt.startswith("isExplicit="):
                            is_user_assigned = alt.lower().endswith("true")
                        elif isinstance(alt, str) and alt.startswith("/subscriptions/"):
                            resource_id = alt
                managed_identities.append(
                    ManagedIdentity(
                        id=sp_id,
                        app_id=app_id,
                        display_name=display_name,
                        identity_type=(
                            ManagedIdentityType.USER_ASSIGNED
                            if is_user_assigned
                            else ManagedIdentityType.SYSTEM_ASSIGNED
                        ),
                        azure_resource_id=resource_id,
                        account_enabled=bool(sp.get("accountEnabled", True)),
                        owner_ids=owner_ids,
                        created_date_time=created_dt,
                        last_sign_in_date_time=last_signin,
                    )
                )
                principal_type_by_id[sp_id] = PrincipalType.MANAGED_IDENTITY
                continue

            verified_pub = sp.get("verifiedPublisher")
            is_verified = isinstance(verified_pub, dict) and bool(
                verified_pub.get("verifiedPublisherId")
            )
            publisher_name = (
                coerce_text(verified_pub.get("displayName")) or None
                if isinstance(verified_pub, dict)
                else None
            )
            raw_tags = [str(t) for t in (sp.get("tags") or []) if isinstance(t, str)]
            if app_id == "00000003-0000-0000-c000-000000000000" and "ResourceApi" not in raw_tags:
                raw_tags.append("ResourceApi")

            creds = _extract_credentials(sp)
            sign_in_audience = str(sp.get("signInAudience") or "AzureADMyOrg")
            if app_id in app_by_app_id:
                app_obj = app_by_app_id[app_id]
                creds.extend(_extract_credentials(app_obj))
                if app_obj.get("signInAudience"):
                    sign_in_audience = str(app_obj["signInAudience"])

            sp_model = ServicePrincipal(
                id=sp_id,
                app_id=app_id,
                display_name=display_name,
                service_principal_type=sp_type,
                account_enabled=bool(sp.get("accountEnabled", True)),
                verified_publisher=is_verified,
                publisher_name=publisher_name,
                app_owner_organization_id=(
                    str(sp["appOwnerOrganizationId"]) if sp.get("appOwnerOrganizationId") else None
                ),
                sign_in_audience=sign_in_audience,
                owner_ids=owner_ids,
                credentials=_dedupe_credentials(creds),
                tags=tuple(sorted(set(raw_tags))),
                created_date_time=created_dt,
                last_sign_in_date_time=last_signin,
            )
            service_principals.append(sp_model)
            principal_type_by_id[sp_id] = (
                PrincipalType.RESOURCE_API
                if sp_model.is_resource_api
                else PrincipalType.SERVICE_PRINCIPAL
            )

        # 8. OAuth2 permission grants
        raw_grants, grants_status = self._get_paginated_with_status(
            f"{GRAPH_V1_BASE}/oauth2PermissionGrants?$top=999",
            allow_graceful_statuses=frozenset({403, 404}),
        )
        collection_status["oauth2_permission_grants"] = (
            grants_status if grants_status in {"collected", "truncated"} else "unavailable"
        )
        oauth_grants: list[OAuth2PermissionGrant] = []
        for g in raw_grants:
            gid = str(g.get("id") or "").strip()
            client_id = str(g.get("clientId") or "").strip()
            resource_id = str(g.get("resourceId") or "").strip()
            consent_raw = str(g.get("consentType") or "Principal")
            if not gid or not client_id or not resource_id:
                continue
            consent_type = (
                ConsentType.ALL_PRINCIPALS
                if consent_raw == ConsentType.ALL_PRINCIPALS.value
                else ConsentType.PRINCIPAL
            )
            oauth_grants.append(
                OAuth2PermissionGrant(
                    id=gid,
                    client_id=client_id,
                    consent_type=consent_type,
                    principal_id=str(g["principalId"]) if g.get("principalId") else None,
                    resource_id=resource_id,
                    scope=str(g.get("scope") or ""),
                )
            )

        # 9. App role assignments per non-resource principal
        app_role_assignments: list[AppRoleAssignment] = []
        for pid, ptype in sorted(principal_type_by_id.items()):
            if ptype == PrincipalType.RESOURCE_API:
                continue
            raw_assignments = self.get_paginated(
                f"{GRAPH_V1_BASE}/servicePrincipals/{pid}/appRoleAssignments?$top=999",
                allow_graceful_statuses=frozenset({403, 404}),
            )
            for item in raw_assignments:
                aid = str(item.get("id") or "").strip()
                res_id = str(item.get("resourceId") or "").strip()
                role_id = str(item.get("appRoleId") or "").strip()
                if not aid or not res_id or not role_id:
                    continue
                role_value = app_role_lookup.get((res_id, role_id)) or str(
                    item.get("appRoleValue") or role_id
                )
                app_role_assignments.append(
                    AppRoleAssignment(
                        id=aid,
                        principal_id=pid,
                        principal_type=ptype,
                        resource_id=res_id,
                        app_role_id=role_id,
                        app_role_value=role_value,
                        created_date_time=_parse_iso_datetime(item.get("createdDateTime")),
                    )
                )

        metadata = TenantMetadata(
            tenant_id=tenant_id,
            tenant_display_name=tenant_name,
            primary_domain=primary_domain,
            as_of_date=collection_ts,
            source_mode="microsoft_graph",
            schema_version="1.0.0",
            sign_in_telemetry_available=sign_in_telemetry_available,
            entra_p2_enabled=entra_p2_enabled,
            workload_id_premium_enabled=workload_id_premium_enabled,
            collection_status=collection_status,
        )
        return TenantSnapshot(
            metadata=metadata,
            users=tuple(sorted(users, key=lambda x: x.id)),
            service_principals=tuple(sorted(service_principals, key=lambda x: x.id)),
            managed_identities=tuple(sorted(managed_identities, key=lambda x: x.id)),
            agent_blueprints=tuple(sorted(agent_blueprints, key=lambda x: x.id)),
            oauth2_permission_grants=tuple(sorted(oauth_grants, key=lambda x: x.id)),
            app_role_assignments=tuple(sorted(app_role_assignments, key=lambda x: x.id)),
        )
