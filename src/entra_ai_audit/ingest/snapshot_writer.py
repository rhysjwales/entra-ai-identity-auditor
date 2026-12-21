"""Deterministic local JSON snapshot writer matching fixtures/demo_tenant/ layout."""

import json
from pathlib import Path
from typing import Any

from entra_ai_audit.ingest.loader import COLLECTION_FILES, OPTIONAL_COLLECTION_FILES
from entra_ai_audit.models.snapshot import TenantSnapshot


def _write_canonical_json(path: Path, payload: Any) -> None:
    rendered = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)
    path.write_text(f"{rendered}\n", encoding="utf-8")


def write_snapshot(snapshot: TenantSnapshot, out_dir: Path) -> Path:
    """Export a TenantSnapshot to a directory matching fixtures/demo_tenant/ layout.

    The written directory can be audited repeatedly offline via:
    ``entra-ai-audit scan --input <out_dir>``.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    dumped = snapshot.model_dump(mode="json")

    _write_canonical_json(out_dir / "tenant_metadata.json", dumped["metadata"])
    for field_name, filename in COLLECTION_FILES:
        _write_canonical_json(out_dir / filename, dumped[field_name])
    for field_name, filename in OPTIONAL_COLLECTION_FILES:
        if dumped[field_name] or snapshot.metadata.collection_status.get(field_name) == "collected":
            _write_canonical_json(out_dir / filename, dumped[field_name])

    return out_dir
