"""Single source of truth for modular hygiene packs, rule IDs, and pack weights."""

from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class PackDefinition:
    """Metadata and canonical rule list for a single Entra hygiene pack."""

    id: str
    name: str
    weight: float
    rules: tuple[tuple[str, str], ...]

    @property
    def rule_ids(self) -> tuple[str, ...]:
        return tuple(rule_id for rule_id, _title in self.rules)


PACK_ORDER: tuple[str, ...] = ("nhi", "groups", "pim", "ca")
ALL_PACKS_TOKEN = "all"

NHI_RULES: tuple[tuple[str, str], ...] = (
    ("NHI-001", "Transitive / Inherited High-Privilege Escalation Chain"),
    ("NHI-002", "Unverified Publisher with Tenant-Wide Sensitive OAuth Consent"),
    ("NHI-003", "Direct Over-Privileged Application Permission on NHI"),
    ("NHI-004", "Orphaned High-Privilege Non-Human Identity"),
    ("NHI-005", "Autonomous AI Agent Without Human Sponsor or Owner"),
    ("NHI-006", "Multi-Hop Agent Blueprint Delegation Sprawl"),
    ("NHI-007", "Managed Identity with Excessive Entra / Graph Privileges"),
    ("NHI-008", "Long-Lived Active Client Secret or Certificate"),
    ("NHI-009", "Expired Credential Retained on Active NHI"),
    ("NHI-010", "Stale / Inactive NHI with Active Credentials & Permissions"),
    ("NHI-011", "Multi-Tenant Unverified Application with Sensitive Scopes"),
    ("NHI-012", "Active Credential Expiring Within 30 Days"),
)

GROUPS_RULES: tuple[tuple[str, str], ...] = (
    ("GRP-001", "Nested Group Privilege Escalation"),
    ("GRP-002", "Hybrid On-Premises Synced AD Group Holding Cloud Privileges"),
    ("GRP-003", "Ownerless or Stale Privileged Security Group"),
    ("GRP-004", "Overly Broad or Risky Dynamic Privileged Group Rule"),
)

PIM_RULES: tuple[tuple[str, str], ...] = (
    ("PIM-001", "Standing Permanent Active Privileged Directory Role Assignment"),
    ("PIM-002", "Weak PIM Role Activation Policy"),
    ("PIM-003", "Global Administrator Count Out of Bounds or Break-Glass Hygiene Failure"),
)

CA_RULES: tuple[tuple[str, str], ...] = (
    ("CA-001", "Legacy Authentication Not Blocked or Missing Baseline MFA Policy"),
    ("CA-002", "Privileged Users Relying on Phishable MFA"),
    ("CA-003", "Missing Workload Identity Conditional Access or Overbroad Policy Exclusions"),
)

PACK_REGISTRY: dict[str, PackDefinition] = {
    "nhi": PackDefinition(
        id="nhi",
        name="AI & Non-Human Identities",
        weight=0.35,
        rules=NHI_RULES,
    ),
    "groups": PackDefinition(
        id="groups",
        name="AD & Entra Groups",
        weight=0.15,
        rules=GROUPS_RULES,
    ),
    "pim": PackDefinition(
        id="pim",
        name="Privileged Identity Management (PIM)",
        weight=0.25,
        rules=PIM_RULES,
    ),
    "ca": PackDefinition(
        id="ca",
        name="Conditional Access & Auth Hygiene",
        weight=0.25,
        rules=CA_RULES,
    ),
}

ALL_RULES: tuple[tuple[str, str], ...] = tuple(
    rule for pack_id in PACK_ORDER for rule in PACK_REGISTRY[pack_id].rules
)

RULE_TO_PACK: dict[str, str] = {
    rule_id: pack_id
    for pack_id in PACK_ORDER
    for rule_id, _title in PACK_REGISTRY[pack_id].rules
}

RULE_TITLES: dict[str, str] = dict(ALL_RULES)


def parse_packs(raw: str | Sequence[str] | None) -> tuple[str, ...]:
    """Parse and validate a pack selector string or sequence into canonical pack IDs."""
    if raw is None:
        return PACK_ORDER

    tokens: list[str]
    if isinstance(raw, str):
        tokens = [part.strip().lower() for part in raw.split(",") if part.strip()]
    else:
        tokens = [str(part).strip().lower() for part in raw if str(part).strip()]

    if not tokens:
        raise ValueError(
            "At least one hygiene pack must be specified. "
            "Valid options: nhi, groups, pim, ca, all."
        )

    valid_tokens = set(PACK_ORDER) | {ALL_PACKS_TOKEN}
    invalid = [token for token in tokens if token not in valid_tokens]
    if invalid:
        raise ValueError(
            f"Unsupported pack(s): {', '.join(invalid)}. "
            "Valid options: nhi, groups, pim, ca, all."
        )

    if ALL_PACKS_TOKEN in tokens:
        return PACK_ORDER

    selected = set(tokens)
    return tuple(pack_id for pack_id in PACK_ORDER if pack_id in selected)


def pack_for_rule(rule_id: str) -> str:
    """Return the pack ID owning a given rule ID."""
    pack_id = RULE_TO_PACK.get(rule_id.upper())
    if pack_id is not None:
        return pack_id
    prefix = rule_id.split("-", 1)[0].upper()
    prefix_map = {"NHI": "nhi", "GRP": "groups", "PIM": "pim", "CA": "ca"}
    return prefix_map.get(prefix, "nhi")


def rules_for_packs(pack_ids: Sequence[str]) -> tuple[str, ...]:
    """Return ordered rule IDs belonging to the given packs."""
    selected = set(pack_ids)
    return tuple(
        rule_id
        for pack_id in PACK_ORDER
        if pack_id in selected
        for rule_id, _title in PACK_REGISTRY[pack_id].rules
    )
