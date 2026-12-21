"""Detection, graph traversal, and risk scoring engine."""

from .catalogue import SENSITIVE_PERMISSIONS, TIER0_PERMISSIONS, TIER1_PERMISSIONS
from .diff import (
    DiffLoadError,
    DiffReport,
    PackScoreDelta,
    compute_diff,
    finding_fingerprint,
    load_audit_report,
)
from .graph_builder import build_permission_graph
from .packs import PACK_ORDER, PACK_REGISTRY, PackDefinition, pack_for_rule, parse_packs
from .rules import evaluate_all_rules, make_finding_id
from .runner import run_audit
from .scoring import CATEGORY_CAPS, SEVERITY_WEIGHTS, calculate_risk_summary, grade_for_score
from .traversal import (
    find_delegation_chains,
    find_nested_group_privilege_paths,
    find_transitive_escalation_paths,
)

__all__ = [
    "CATEGORY_CAPS",
    "PACK_ORDER",
    "PACK_REGISTRY",
    "SENSITIVE_PERMISSIONS",
    "SEVERITY_WEIGHTS",
    "TIER0_PERMISSIONS",
    "TIER1_PERMISSIONS",
    "DiffLoadError",
    "DiffReport",
    "PackDefinition",
    "PackScoreDelta",
    "build_permission_graph",
    "calculate_risk_summary",
    "compute_diff",
    "evaluate_all_rules",
    "find_delegation_chains",
    "find_nested_group_privilege_paths",
    "find_transitive_escalation_paths",
    "finding_fingerprint",
    "grade_for_score",
    "load_audit_report",
    "make_finding_id",
    "pack_for_rule",
    "parse_packs",
    "run_audit",
]
