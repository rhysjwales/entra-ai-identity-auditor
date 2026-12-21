"""Detection, graph traversal, and risk scoring engine."""

from .catalogue import SENSITIVE_PERMISSIONS, TIER0_PERMISSIONS, TIER1_PERMISSIONS
from .graph_builder import build_permission_graph
from .rules import evaluate_all_rules, make_finding_id
from .runner import run_audit
from .scoring import CATEGORY_CAPS, SEVERITY_WEIGHTS, calculate_risk_summary, grade_for_score
from .traversal import find_delegation_chains, find_transitive_escalation_paths

__all__ = [
    "CATEGORY_CAPS",
    "SENSITIVE_PERMISSIONS",
    "SEVERITY_WEIGHTS",
    "TIER0_PERMISSIONS",
    "TIER1_PERMISSIONS",
    "build_permission_graph",
    "calculate_risk_summary",
    "evaluate_all_rules",
    "find_delegation_chains",
    "find_transitive_escalation_paths",
    "grade_for_score",
    "make_finding_id",
    "run_audit",
]
