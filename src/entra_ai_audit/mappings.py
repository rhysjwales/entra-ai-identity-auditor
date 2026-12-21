"""Verified governance and security framework control mappings for all modular hygiene packs.

All mapping data lives in this single module. Thin re-exports are provided in
``entra_ai_audit.mapping.frameworks`` for convenience.
"""

from entra_ai_audit.models.findings import ControlMapping

# 1. OWASP Top 10 for Agentic Applications for 2026 (published 9 December 2025)
OWASP_FRAMEWORK_NAME = "OWASP Top 10 for Agentic Applications for 2026"
OWASP_CITATION = "OWASP Top 10 for Agentic Applications for 2026 (published 9 December 2025)"

OWASP_AGENTIC_2026_CONTROLS: dict[str, str] = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution (RCE)",
    "ASI06": "Memory & Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}

# 2. NIST NCCoE project: Software and AI Agent Identity and Authorization
# Concept Paper February 2026, Summary of Comments September 2026.
# No numbered practice guide control IDs exist yet; map strictly to thematic capability areas.
NIST_FRAMEWORK_NAME = "NIST NCCoE Software and AI Agent Identity and Authorization"
NIST_CITATION = "NIST NCCoE AI Agent Identity Concept Paper (Feb 2026)"
NIST_NOTE = (
    "The NIST NCCoE Software and AI Agent Identity and Authorization practice guide is not "
    "yet published (Concept Paper February 2026; Summary of Comments September 2026). "
    "Findings map strictly to its four thematic capability areas without numbered control IDs."
)

NIST_NCCOE_CAPABILITY_AREAS: tuple[str, ...] = (
    "Agent Identification & Lifecycle",
    "Authentication & Credential Hygiene",
    "Scoped Authorization & Delegation",
    "Auditability & Human Oversight",
)

# 3. UK Cyber Essentials (NCSC Requirements for IT Infrastructure v3.3 and IASME Danzell
# question set, effective 27 April 2026).
CYBER_ESSENTIALS_FRAMEWORK_NAME = "UK Cyber Essentials"
CYBER_ESSENTIALS_CITATION = (
    "NCSC Requirements for IT Infrastructure v3.3 / IASME Danzell (effective 27 April 2026)"
)
CYBER_ESSENTIALS_CLOUD_NOTE = (
    "Cloud services (Microsoft 365, Entra ID, SaaS) cannot be excluded from scope. "
    "MFA is mandatory on all cloud services (automatic fail if missing, Danzell A7.14 to A7.17). "
    "Passwordless authentication (FIDO2, security keys) is recognised under User access control."
)

UK_CYBER_ESSENTIALS_CONTROLS: tuple[str, ...] = (
    "Firewalls",
    "Secure configuration",
    "Security update management",
    "User access control",
    "Malware protection",
)

STANDARDS_NOTE = (
    "Framework alignment reflects verified published titles for OWASP Top 10 for Agentic "
    "Applications for 2026 (published 9 December 2025) and UK Cyber Essentials (NCSC "
    "Requirements for IT Infrastructure v3.3 and IASME Danzell question set, effective "
    "27 April 2026). The NIST NCCoE Software and AI Agent Identity and Authorization "
    "practice guide is not yet published; findings map strictly to the four thematic "
    "capability areas in the NIST NCCoE AI Agent Identity Concept Paper (Feb 2026) "
    "(Summary of Comments September 2026)."
)


def _owasp(code: str) -> ControlMapping:
    return ControlMapping(
        framework=OWASP_FRAMEWORK_NAME,
        control_id=code,
        control_name=OWASP_AGENTIC_2026_CONTROLS[code],
        citation=OWASP_CITATION,
    )


def _nist(capability_area: str) -> ControlMapping:
    if capability_area not in NIST_NCCOE_CAPABILITY_AREAS:
        raise ValueError(f"Unknown NIST NCCoE capability area: {capability_area}")
    return ControlMapping(
        framework=NIST_FRAMEWORK_NAME,
        control_id="Thematic Capability Area",
        control_name=capability_area,
        citation=NIST_CITATION,
        verification_note=NIST_NOTE,
    )


def _ce(control_name: str) -> ControlMapping:
    if control_name not in UK_CYBER_ESSENTIALS_CONTROLS:
        raise ValueError(f"Unknown UK Cyber Essentials technical control: {control_name}")
    return ControlMapping(
        framework=CYBER_ESSENTIALS_FRAMEWORK_NAME,
        control_id="Technical Control",
        control_name=control_name,
        citation=CYBER_ESSENTIALS_CITATION,
    )


RULE_CONTROL_MAPPINGS: dict[str, tuple[ControlMapping, ...]] = {
    "NHI-001": (
        _owasp("ASI03"),
        _owasp("ASI08"),
        _nist("Scoped Authorization & Delegation"),
        _ce("User access control"),
    ),
    "NHI-002": (
        _owasp("ASI04"),
        _owasp("ASI03"),
        _nist("Scoped Authorization & Delegation"),
        _ce("User access control"),
        _ce("Secure configuration"),
    ),
    "NHI-003": (
        _owasp("ASI03"),
        _owasp("ASI02"),
        _nist("Scoped Authorization & Delegation"),
        _ce("User access control"),
    ),
    "NHI-004": (
        _owasp("ASI03"),
        _owasp("ASI10"),
        _nist("Agent Identification & Lifecycle"),
        _ce("User access control"),
    ),
    "NHI-005": (
        _owasp("ASI09"),
        _owasp("ASI10"),
        _nist("Auditability & Human Oversight"),
        _ce("User access control"),
    ),
    "NHI-006": (
        _owasp("ASI08"),
        _owasp("ASI07"),
        _nist("Scoped Authorization & Delegation"),
        _nist("Auditability & Human Oversight"),
        _ce("Secure configuration"),
        _ce("User access control"),
    ),
    "NHI-007": (
        _owasp("ASI03"),
        _owasp("ASI02"),
        _nist("Scoped Authorization & Delegation"),
        _ce("User access control"),
    ),
    "NHI-008": (
        _owasp("ASI03"),
        _nist("Authentication & Credential Hygiene"),
        _ce("Secure configuration"),
    ),
    "NHI-009": (
        _owasp("ASI03"),
        _nist("Authentication & Credential Hygiene"),
        _ce("Secure configuration"),
    ),
    "NHI-010": (
        _owasp("ASI10"),
        _owasp("ASI03"),
        _nist("Agent Identification & Lifecycle"),
        _ce("User access control"),
    ),
    "NHI-011": (
        _owasp("ASI04"),
        _nist("Agent Identification & Lifecycle"),
        _nist("Scoped Authorization & Delegation"),
        _ce("Secure configuration"),
    ),
    "NHI-012": (
        _owasp("ASI08"),
        _nist("Authentication & Credential Hygiene"),
        _ce("Secure configuration"),
    ),
    # Pack 1: AD & Entra Groups (GRP-001 to GRP-004)
    "GRP-001": (
        _owasp("ASI03"),
        _owasp("ASI08"),
        _nist("Scoped Authorization & Delegation"),
        _ce("User access control"),
    ),
    "GRP-002": (
        _owasp("ASI03"),
        _owasp("ASI04"),
        _nist("Scoped Authorization & Delegation"),
        _ce("User access control"),
        _ce("Secure configuration"),
    ),
    "GRP-003": (
        _owasp("ASI03"),
        _owasp("ASI10"),
        _nist("Auditability & Human Oversight"),
        _ce("User access control"),
    ),
    "GRP-004": (
        _owasp("ASI03"),
        _owasp("ASI08"),
        _nist("Scoped Authorization & Delegation"),
        _ce("Secure configuration"),
        _ce("User access control"),
    ),
    # Pack 2: Privileged Identity Management (PIM-001 to PIM-003)
    "PIM-001": (
        _owasp("ASI03"),
        _nist("Scoped Authorization & Delegation"),
        _nist("Auditability & Human Oversight"),
        _ce("User access control"),
    ),
    "PIM-002": (
        _owasp("ASI03"),
        _nist("Authentication & Credential Hygiene"),
        _nist("Auditability & Human Oversight"),
        _ce("User access control"),
        _ce("Secure configuration"),
    ),
    "PIM-003": (
        _owasp("ASI03"),
        _owasp("ASI08"),
        _nist("Auditability & Human Oversight"),
        _ce("User access control"),
        _ce("Secure configuration"),
    ),
    # Pack 3: Conditional Access & Auth Hygiene (CA-001 to CA-003)
    "CA-001": (
        _owasp("ASI03"),
        _nist("Authentication & Credential Hygiene"),
        _ce("User access control"),
        _ce("Secure configuration"),
    ),
    "CA-002": (
        _owasp("ASI03"),
        _nist("Authentication & Credential Hygiene"),
        _ce("User access control"),
    ),
    "CA-003": (
        _owasp("ASI03"),
        _owasp("ASI02"),
        _nist("Scoped Authorization & Delegation"),
        _nist("Authentication & Credential Hygiene"),
        _ce("User access control"),
        _ce("Secure configuration"),
    ),
}


def get_control_mappings(rule_id: str) -> tuple[ControlMapping, ...]:
    """Return verified governance control mappings for a given rule ID."""
    return RULE_CONTROL_MAPPINGS.get(rule_id, ())


__all__ = [
    "CYBER_ESSENTIALS_CITATION",
    "CYBER_ESSENTIALS_CLOUD_NOTE",
    "CYBER_ESSENTIALS_FRAMEWORK_NAME",
    "NIST_CITATION",
    "NIST_FRAMEWORK_NAME",
    "NIST_NCCOE_CAPABILITY_AREAS",
    "NIST_NOTE",
    "OWASP_AGENTIC_2026_CONTROLS",
    "OWASP_CITATION",
    "OWASP_FRAMEWORK_NAME",
    "RULE_CONTROL_MAPPINGS",
    "STANDARDS_NOTE",
    "UK_CYBER_ESSENTIALS_CONTROLS",
    "get_control_mappings",
]
