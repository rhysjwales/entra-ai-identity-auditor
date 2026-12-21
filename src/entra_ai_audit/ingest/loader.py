"""Offline JSON snapshot loader and bundled demo fixture resolver."""

import importlib.resources
import json
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from entra_ai_audit.ingest.normalise import normalise_snapshot_payload
from entra_ai_audit.models.entities import ensure_utc
from entra_ai_audit.models.snapshot import TenantSnapshot


class SnapshotLoadError(Exception):
    """Raised when an offline tenant snapshot cannot be read or validated."""


COLLECTION_FILES: tuple[tuple[str, str], ...] = (
    ("users", "users.json"),
    ("service_principals", "service_principals.json"),
    ("managed_identities", "managed_identities.json"),
    ("agent_blueprints", "agent_blueprints.json"),
    ("oauth2_permission_grants", "oauth2_permission_grants.json"),
    ("app_role_assignments", "app_role_assignments.json"),
)

OPTIONAL_COLLECTION_FILES: tuple[tuple[str, str], ...] = (
    ("groups", "groups.json"),
    ("role_assignments", "role_assignments.json"),
    ("role_policies", "role_policies.json"),
    ("conditional_access_policies", "conditional_access_policies.json"),
    ("auth_methods", "auth_methods.json"),
)


def _resolve_bundled_fixture_dir(package_subdir: str, repo_subdir: str, label: str) -> Path:
    """Locate a bundled offline tenant fixture directory."""
    # 1. Check packaged resource inside installed wheel
    try:
        pkg_dir = importlib.resources.files("entra_ai_audit").joinpath(package_subdir)
        pkg_path = Path(str(pkg_dir))
        if pkg_path.is_dir() and (pkg_path / "tenant_metadata.json").is_file():
            return pkg_path
    except (FileNotFoundError, ModuleNotFoundError, TypeError):
        pass

    # 2. Fall back to repository checkout layout
    repo_fixture = Path(__file__).resolve().parents[3] / "fixtures" / repo_subdir
    if repo_fixture.is_dir() and (repo_fixture / "tenant_metadata.json").is_file():
        return repo_fixture

    raise SnapshotLoadError(
        f"Bundled {label} fixture directory could not be found. "
        "Reinstall entra-ai-identity-auditor or supply --input explicitly."
    )


def resolve_demo_fixture_dir() -> Path:
    """Locate the bundled offline demo tenant fixture directory."""
    return _resolve_bundled_fixture_dir("demo_tenant", "demo_tenant", "demo tenant")


def resolve_remediated_fixture_dir() -> Path:
    """Locate the bundled offline remediated tenant fixture directory."""
    return _resolve_bundled_fixture_dir(
        "remediated_tenant", "remediated_tenant", "remediated tenant"
    )


def _read_json_file(path: Path) -> Any:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SnapshotLoadError(f"Failed to read snapshot file '{path}': {exc}") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SnapshotLoadError(f"Malformed JSON in '{path}': {exc}") from exc


def load_snapshot(
    input_path: Path,
    *,
    as_of_override: datetime | None = None,
) -> TenantSnapshot:
    """Load and validate an offline TenantSnapshot from a directory or JSON file."""
    if not input_path.exists():
        raise SnapshotLoadError(f"Input path does not exist: '{input_path}'")

    payload: dict[str, Any]
    if input_path.is_file():
        loaded = _read_json_file(input_path)
        if not isinstance(loaded, dict):
            raise SnapshotLoadError(
                f"Snapshot JSON file '{input_path}' must contain a top-level JSON object."
            )
        payload = loaded
    elif input_path.is_dir():
        metadata_file = input_path / "tenant_metadata.json"
        if not metadata_file.is_file():
            raise SnapshotLoadError(
                f"Snapshot directory '{input_path}' is missing required 'tenant_metadata.json'."
            )
        metadata_raw = _read_json_file(metadata_file)
        if not isinstance(metadata_raw, dict):
            raise SnapshotLoadError(
                f"Metadata file '{metadata_file}' must contain a top-level JSON object."
            )
        raw_status = metadata_raw.get("collection_status")
        collection_status = dict(raw_status) if isinstance(raw_status, dict) else {}
        payload = {"metadata": {**metadata_raw, "collection_status": collection_status}}
        for field_name, filename in COLLECTION_FILES:
            file_path = input_path / filename
            if file_path.is_file():
                payload[field_name] = _read_json_file(file_path)
            else:
                payload[field_name] = []
        for field_name, filename in OPTIONAL_COLLECTION_FILES:
            file_path = input_path / filename
            if file_path.is_file():
                payload[field_name] = _read_json_file(file_path)
                collection_status.setdefault(field_name, "collected")
            else:
                payload[field_name] = []
    else:
        raise SnapshotLoadError(f"Input path is neither a file nor directory: '{input_path}'")

    try:
        payload = normalise_snapshot_payload(payload)
        snapshot = TenantSnapshot.model_validate(payload)
    except ValidationError as exc:
        raise SnapshotLoadError(f"Tenant snapshot validation failed: {exc}") from exc
    except ValueError as exc:
        raise SnapshotLoadError(str(exc)) from exc

    if as_of_override is not None:
        normalised = ensure_utc(as_of_override)
        assert normalised is not None
        updated_meta = snapshot.metadata.model_copy(update={"as_of_date": normalised})
        snapshot = snapshot.model_copy(update={"metadata": updated_meta})

    return snapshot


def load_demo_snapshot(*, as_of_override: datetime | None = None) -> TenantSnapshot:
    """Load the bundled Severn Valley Logistics Ltd synthetic offline demo snapshot."""
    return load_snapshot(resolve_demo_fixture_dir(), as_of_override=as_of_override)


def load_remediated_snapshot(*, as_of_override: datetime | None = None) -> TenantSnapshot:
    """Load the bundled Severn Valley Logistics Ltd post-remediation offline snapshot."""
    return load_snapshot(resolve_remediated_fixture_dir(), as_of_override=as_of_override)
