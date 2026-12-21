"""End-to-end audit orchestrator converting a TenantSnapshot into an AuditReport."""

from datetime import datetime

from entra_ai_audit import __version__
from entra_ai_audit.engine.graph_builder import build_permission_graph
from entra_ai_audit.engine.rules import evaluate_all_rules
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
) -> AuditReport:
    """Execute the deterministic Stage 1 detection and scoring pipeline."""
    adjacency = build_permission_graph(snapshot)
    findings = evaluate_all_rules(snapshot, adjacency, max_depth=max_depth)
    risk_summary = calculate_risk_summary(findings)

    inventory = InventorySummary(
        users=len(snapshot.users),
        service_principals=len(snapshot.service_principals),
        managed_identities=len(snapshot.managed_identities),
        agent_blueprints=len(snapshot.agent_blueprints),
        oauth2_permission_grants=len(snapshot.oauth2_permission_grants),
        app_role_assignments=len(snapshot.app_role_assignments),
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
        inventory=inventory,
        risk_summary=risk_summary,
        findings=findings,
        standards_note=STANDARDS_NOTE,
    )
