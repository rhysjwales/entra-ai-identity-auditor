"""Safe coercion helpers for malformed snapshot and Graph field values."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from entra_ai_audit.models.entities import ensure_utc

_OPTIONAL_DATE_FIELDS: dict[str, tuple[str, ...]] = {
    "users": ("last_sign_in_date_time",),
    "service_principals": ("created_date_time", "last_sign_in_date_time"),
    "managed_identities": ("created_date_time", "last_sign_in_date_time"),
    "agent_blueprints": ("created_date_time", "last_sign_in_date_time"),
    "groups": ("created_date_time", "last_activity_date_time"),
    "role_assignments": ("start_date_time", "end_date_time"),
    "app_role_assignments": ("created_date_time",),
}

_DISPLAY_NAME_COLLECTIONS: tuple[str, ...] = (
    "users",
    "service_principals",
    "managed_identities",
    "agent_blueprints",
    "groups",
    "conditional_access_policies",
    "auth_methods",
)

_COLLECTION_KEYS: tuple[str, ...] = (
    "users",
    "service_principals",
    "managed_identities",
    "agent_blueprints",
    "oauth2_permission_grants",
    "app_role_assignments",
    "groups",
    "role_assignments",
    "role_policies",
    "conditional_access_policies",
    "auth_methods",
)


def parse_iso_datetime(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp, returning None for missing or invalid values.

    Invalid inputs never raise and never produce NaN-like sentinel values.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        return ensure_utc(value)
    if not isinstance(value, str):
        return None
    normalised = value.strip()
    if not normalised:
        return None
    if normalised.endswith("Z"):
        normalised = f"{normalised[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(normalised)
    except ValueError:
        return None
    return ensure_utc(parsed)


def coerce_text(value: Any, fallback: str = "") -> str:
    """Coerce a possibly-null or wrong-type field into a usable display string."""
    if value is None:
        return fallback
    if isinstance(value, str):
        text = value.strip()
        return text or fallback
    if isinstance(value, bool):
        return fallback
    if isinstance(value, (int, float)):
        return str(value)
    return fallback


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return []


def _normalise_credential(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    start = parse_iso_datetime(raw.get("start_date_time", raw.get("startDateTime")))
    end = parse_iso_datetime(raw.get("end_date_time", raw.get("endDateTime")))
    if start is None or end is None or end <= start:
        return None
    key_id = coerce_text(raw.get("key_id", raw.get("keyId")))
    if not key_id:
        return None
    credential_type = raw.get("credential_type", raw.get("credentialType", "Secret"))
    custom_key = raw.get("custom_key_identifier", raw.get("customKeyIdentifier"))
    return {
        "key_id": key_id,
        "display_name": coerce_text(raw.get("display_name", raw.get("displayName"))),
        "credential_type": credential_type if isinstance(credential_type, str) else "Secret",
        "start_date_time": start,
        "end_date_time": end,
        "custom_key_identifier": custom_key if isinstance(custom_key, str) else None,
    }


def _normalise_entity(collection: str, raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    entity = dict(raw)
    fallback_id = coerce_text(
        entity.get("id") or entity.get("user_id") or entity.get("userId"),
        "unknown",
    )
    if collection in _DISPLAY_NAME_COLLECTIONS:
        entity["display_name"] = coerce_text(
            entity.get("display_name", entity.get("displayName")),
            fallback_id,
        )
    for field_name in _OPTIONAL_DATE_FIELDS.get(collection, ()):
        if field_name in entity:
            entity[field_name] = parse_iso_datetime(entity.get(field_name))
        camel = "".join(
            part.capitalize() if idx else part for idx, part in enumerate(field_name.split("_"))
        )
        if camel in entity and field_name not in raw:
            entity[field_name] = parse_iso_datetime(entity.get(camel))
    if "credentials" in entity:
        entity["credentials"] = [
            cred
            for cred in (
                _normalise_credential(item) for item in _as_list(entity.get("credentials"))
            )
            if cred is not None
        ]
    return entity


def normalise_snapshot_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Coerce malformed snapshot fields so validation never sees null names or bad dates."""
    normalised = dict(payload)
    metadata_raw = normalised.get("metadata")
    metadata = dict(metadata_raw) if isinstance(metadata_raw, dict) else {}
    tenant_id = coerce_text(metadata.get("tenant_id"), "unknown-tenant")
    metadata["tenant_id"] = tenant_id
    metadata["tenant_display_name"] = coerce_text(
        metadata.get("tenant_display_name"),
        "Unknown Entra Tenant",
    )
    if "primary_domain" in metadata:
        metadata["primary_domain"] = coerce_text(metadata.get("primary_domain"), "unknown.example")
    if "as_of_date" in metadata:
        parsed_as_of = parse_iso_datetime(metadata.get("as_of_date"))
        if parsed_as_of is None:
            raise ValueError(
                f"Invalid as_of_date {metadata.get('as_of_date')!r}: expected an ISO-8601 timestamp."
            )
        metadata["as_of_date"] = parsed_as_of
    normalised["metadata"] = metadata

    for key in _COLLECTION_KEYS:
        if key not in normalised:
            continue
        raw_collection = normalised.get(key)
        if raw_collection is None:
            normalised[key] = []
            continue
        if not isinstance(raw_collection, (list, tuple)):
            continue
        items = []
        for raw in raw_collection:
            entity = _normalise_entity(key, raw)
            if entity is not None:
                items.append(entity)
        normalised[key] = items
    return normalised
