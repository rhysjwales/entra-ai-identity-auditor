"""Stage 3 least-privilege PowerShell 7 remediation script generator."""

from .generator import (
    REMEDIATION_SPECS,
    GeneratedScript,
    RemediationError,
    RemediationResult,
    RemediationSpec,
    generate_remediations,
    load_audit_report,
    ps_comment_escape,
    ps_single_quote_escape,
)

__all__ = [
    "REMEDIATION_SPECS",
    "GeneratedScript",
    "RemediationError",
    "RemediationResult",
    "RemediationSpec",
    "generate_remediations",
    "load_audit_report",
    "ps_comment_escape",
    "ps_single_quote_escape",
]
