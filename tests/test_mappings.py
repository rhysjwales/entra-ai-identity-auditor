"""Verification tests for published governance and standards control mappings."""

from pathlib import Path

from entra_ai_audit import mappings
from entra_ai_audit.mapping import frameworks


def test_owasp_agentic_2026_exact_published_strings() -> None:
    expected = {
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
    actual = mappings.OWASP_AGENTIC_2026_CONTROLS
    assert actual == expected


def test_nist_nccoe_thematic_capability_areas_and_citation() -> None:
    assert mappings.NIST_NCCOE_CAPABILITY_AREAS == (
        "Agent Identification & Lifecycle",
        "Authentication & Credential Hygiene",
        "Scoped Authorization & Delegation",
        "Auditability & Human Oversight",
    )
    assert mappings.NIST_CITATION == "NIST NCCoE AI Agent Identity Concept Paper (Feb 2026)"
    assert "not yet published" in mappings.STANDARDS_NOTE


def test_uk_cyber_essentials_exact_five_technical_controls() -> None:
    assert mappings.UK_CYBER_ESSENTIALS_CONTROLS == (
        "Firewalls",
        "Secure configuration",
        "Security update management",
        "User access control",
        "Malware protection",
    )
    assert "A7.14 to A7.17" in mappings.CYBER_ESSENTIALS_CLOUD_NOTE
    assert "FIDO2" in mappings.CYBER_ESSENTIALS_CLOUD_NOTE


def test_all_twenty_two_rules_mapped_to_all_three_frameworks() -> None:
    expected_rules = sorted(
        [f"NHI-{i:03d}" for i in range(1, 13)]
        + [f"GRP-{i:03d}" for i in range(1, 5)]
        + [f"PIM-{i:03d}" for i in range(1, 4)]
        + [f"CA-{i:03d}" for i in range(1, 4)]
    )
    assert sorted(mappings.RULE_CONTROL_MAPPINGS.keys()) == expected_rules

    for rule_id in expected_rules:
        items = mappings.get_control_mappings(rule_id)
        frameworks_seen = {m.framework for m in items}
        assert mappings.OWASP_FRAMEWORK_NAME in frameworks_seen
        assert mappings.NIST_FRAMEWORK_NAME in frameworks_seen
        assert mappings.CYBER_ESSENTIALS_FRAMEWORK_NAME in frameworks_seen

        for item in items:
            assert "verify against published source" not in item.verification_note.lower()
            assert "SP 1800-" not in item.control_id
            assert "SP 1800-" not in item.control_name
            assert "SP 1800-" not in item.citation
            assert "SP 1800-" not in item.verification_note


def test_no_invented_sp_1800_control_ids_in_mappings_module() -> None:
    mappings_path = Path(mappings.__file__)
    source = mappings_path.read_text(encoding="utf-8")
    assert "SP 1800-" not in source


def test_mapping_frameworks_reexports_mappings() -> None:
    assert frameworks.RULE_CONTROL_MAPPINGS is mappings.RULE_CONTROL_MAPPINGS
    assert frameworks.get_control_mappings is mappings.get_control_mappings
