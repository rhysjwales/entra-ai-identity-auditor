"""End-to-end audit orchestrator converting a TenantSnapshot into an AuditReport."""

from collections.abc import Sequence
from datetime import datetime

from entra_ai_audit import __version__
from entra_ai_audit.engine.graph_builder import build_permission_graph
from entra_ai_audit.engine.packs import parse_packs
from entra_ai_audit.engine.rules import evaluate_rules_with_status
from entra_ai_audit.engine.scoring import calculate_risk_summary
from entra_ai_audit.mappings import STANDARDS_NOTE
from entra_ai_audit.models.entities import ensure_utc
from entra_ai_audit.models.findings import AuditReport, InventorySummary
from entra_ai_audit.models.snapshot import TenantSnapshot


def run_audit(
    snapshot: TenantSnapshot,
    *,
    max_depth: int = 5,
    generated_at_utc: datetime | None = None,
    packs: Sequence[str] | str | None = None,
) -> AuditReport:
    """Execute the deterministic modular hygiene detection and scoring pipeline."""
    selected_packs = parse_packs(packs)
    adjacency = build_permission_graph(snapshot)
    findings, check_evaluations = evaluate_rules_with_status(
        snapshot,
        adjacency,
        max_depth=max_depth,
        packs=selected_packs,
    )
    risk_summary = calculate_risk_summary(
        findings,
        check_evaluations=check_evaluations,
        enabled_packs=selected_packs,
    )

    inventory = InventorySummary(
        users=len(snapshot.users),
        service_principals=len(snapshot.service_principals),
        managed_identities=len(snapshot.managed_identities),
        agent_blueprints=len(snapshot.agent_blueprints),
        oauth2_permission_grants=len(snapshot.oauth2_permission_grants),
        app_role_assignments=len(snapshot.app_role_assignments),
        groups=len(snapshot.groups),
        role_assignments=len(snapshot.role_assignments),
        role_policies=len(snapshot.role_policies),
        conditional_access_policies=len(snapshot.conditional_access_policies),
        auth_methods=len(snapshot.auth_methods),
    )

    generated_ts = (
        ensure_utc(generated_at_utc)
        if generated_at_utc is not None
        else snapshot.metadata.as_of_date
    )
    assert generated_ts is not None

    return AuditReport(
        tool_version=__version__,
        schema_version=snapshot.metadata.schema_version,
        tenant_id=snapshot.metadata.tenant_id,
        tenant_display_name=snapshot.metadata.tenant_display_name,
        primary_domain=snapshot.metadata.primary_domain,
        as_of_date=snapshot.metadata.as_of_date,
        source_mode=snapshot.metadata.source_mode,
        generated_at_utc=generated_ts,
        enabled_packs=selected_packs,
        inventory=inventory,
        risk_summary=risk_summary,
        findings=findings,
        check_evaluations=check_evaluations,
        sign_in_telemetry_available=snapshot.metadata.sign_in_telemetry_available,
        entra_p2_enabled=snapshot.metadata.entra_p2_enabled,
        workload_id_premium_enabled=snapshot.metadata.workload_id_premium_enabled,
        security_defaults_enabled=snapshot.metadata.security_defaults_enabled,
        collection_status=dict(snapshot.metadata.collection_status),
        standards_note=STANDARDS_NOTE,
    )
