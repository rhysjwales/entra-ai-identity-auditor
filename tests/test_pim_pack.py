"""Unit and integration tests for PIM pack (PIM-001 to PIM-003) and licence awareness."""

from datetime import timedelta
from pathlib import Path

from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.models.entities import (
    DirectoryRoleAssignment,
    HumanUser,
    RoleActivationPolicy,
)
from entra_ai_audit.models.enums import (
    CheckStatus,
    NotEvaluatedReason,
    RoleAssignmentKind,
)
from entra_ai_audit.models.snapshot import TenantMetadata, TenantSnapshot
from entra_ai_audit.remediation.generator import generate_remediations
from entra_ai_audit.reporting.json_renderer import write_json_report

from .conftest import AS_OF


def _user(uid: str, upn: str, **kwargs: object) -> HumanUser:
    return HumanUser(id=uid, user_principal_name=upn, display_name=upn.split("@")[0], **kwargs)  # type: ignore[arg-type]


def test_pim_001_standing_role_excludes_break_glass_and_works_without_p2(
    tmp_path: Path,
    base_metadata: TenantMetadata,
) -> None:
    u_admin = _user("u-1", "admin.one@severnvalleylogistics.example", is_privileged=True)
    u_bg = _user(
        "u-bg",
        "breakglass@severnvalleylogistics.example",
        is_privileged=True,
        is_break_glass=True,
        fido2_registered=True,
        on_premises_sync_enabled=False,
    )
    u_jit = _user("u-jit", "admin.jit@severnvalleylogistics.example", is_privileged=True)

    meta_p1 = base_metadata.model_copy(update={"entra_p2_enabled": False})
    snap = TenantSnapshot(
        metadata=meta_p1,
        users=(u_admin, u_bg, u_jit),
        role_assignments=(
            DirectoryRoleAssignment(
                id="ra-1",
                principal_id="u-1",
                role_name="Global Administrator",
                assignment_kind=RoleAssignmentKind.ACTIVE,
            ),
            DirectoryRoleAssignment(
                id="ra-bg",
                principal_id="u-bg",
                role_name="Global Administrator",
                assignment_kind=RoleAssignmentKind.ACTIVE,
                is_break_glass=True,
            ),
            DirectoryRoleAssignment(
                id="ra-jit",
                principal_id="u-jit",
                role_name="Application Administrator",
                assignment_kind=RoleAssignmentKind.ACTIVE,
                end_date_time=AS_OF + timedelta(hours=4),
            ),
        ),
    )

    report = run_audit(snap, packs="pim")
    pim001 = [f for f in report.findings if f.rule_id == "PIM-001"]
    assert len(pim001) == 1
    assert pim001[0].subject_id == "u-1"

    # Without Entra ID P2, PIM-002 MUST be NOT_EVALUATED (licence_required), never PASSED
    evals = {c.rule_id: c for c in report.check_evaluations}
    assert evals["PIM-001"].status == CheckStatus.TRIGGERED
    assert evals["PIM-002"].status == CheckStatus.NOT_EVALUATED
    assert evals["PIM-002"].reason == NotEvaluatedReason.LICENCE_REQUIRED
    assert evals["PIM-003"].status == CheckStatus.PASSED  # 2 Global Admins, healthy break-glass

    # Verify REM-PIM-001 script enforces >= 2 Global Administrators guardrail
    findings_file = write_json_report(report, tmp_path / "findings.json")
    rem = generate_remediations(findings_file, tmp_path / "rem", rule_filter="PIM-001")
    text = rem.scripts[0].path.read_text(encoding="utf-8")
    assert "at least 2 Global Administrators" in text
    assert "$PSCmdlet.ShouldProcess" in text


def test_pim_002_weak_activation_policy_with_p2_enabled(
    base_metadata: TenantMetadata,
) -> None:
    meta_p2 = base_metadata.model_copy(update={"entra_p2_enabled": True})
    snap = TenantSnapshot(
        metadata=meta_p2,
        role_policies=(
            RoleActivationPolicy(
                role_name="Global Administrator",
                role_definition_id="ga-def",
                requires_mfa=True,
                requires_phishing_resistant_mfa=False,
                requires_auth_context=False,
                requires_approval=False,
                max_activation_duration_hours=10.0,
            ),
            RoleActivationPolicy(
                role_name="Privileged Role Administrator",
                role_definition_id="pra-def",
                requires_mfa=True,
                requires_phishing_resistant_mfa=True,
                requires_approval=True,
                max_activation_duration_hours=4.0,
            ),
        ),
    )
    report = run_audit(snap, packs="pim")
    pim002 = [f for f in report.findings if f.rule_id == "PIM-002"]
    assert len(pim002) == 1
    assert pim002[0].subject_id == "ga-def"
    assert len(pim002[0].evidence["weaknesses"]) == 3


def test_pim_003_global_admin_bounds_and_break_glass_hygiene(
    tmp_path: Path,
    base_metadata: TenantMetadata,
) -> None:
    users = tuple(
        _user(
            f"u-{i}",
            f"ga{i}@severnvalleylogistics.example",
            is_privileged=True,
            is_break_glass=(i == 0),
            on_premises_sync_enabled=(i == 0),
            account_enabled=(i != 0),
            fido2_registered=False,
        )
        for i in range(5)
    )
    assignments = tuple(
        DirectoryRoleAssignment(
            id=f"ra-{i}",
            principal_id=f"u-{i}",
            role_name="Global Administrator",
            assignment_kind=RoleAssignmentKind.ELIGIBLE,
            is_break_glass=(i == 0),
        )
        for i in range(5)
    )
    snap = TenantSnapshot(
        metadata=base_metadata.model_copy(update={"entra_p2_enabled": True}),
        users=users,
        role_assignments=assignments,
    )
    report = run_audit(snap, packs="pim")
    pim003 = [f for f in report.findings if f.rule_id == "PIM-003"]
    assert len(pim003) == 2
    check_types = {f.evidence["check_type"] for f in pim003}
    assert check_types == {"global_admin_count", "break_glass_hygiene"}

    # Verify REM-PIM-003 preserves >= 2 Global Administrators
    findings_file = write_json_report(report, tmp_path / "findings.json")
    rem = generate_remediations(findings_file, tmp_path / "rem", rule_filter="PIM-003")
    assert len(rem.scripts) == 2
    assert all("At least 2 Global Administrators MUST remain" in s.path.read_text(encoding="utf-8") for s in rem.scripts)
