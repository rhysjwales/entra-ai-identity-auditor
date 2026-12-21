"""Unit and integration tests for Stage 3 PowerShell 7 remediation script generator."""

import json
import re
from pathlib import Path

from typer.testing import CliRunner

from entra_ai_audit.cli import app
from entra_ai_audit.remediation.generator import (
    REMEDIATION_SPECS,
    generate_remediations,
    ps_comment_escape,
    ps_single_quote_escape,
)

runner = CliRunner()


def test_remediate_generates_valid_scripts_for_all_18_golden_demo_findings(
    tmp_path: Path,
) -> None:
    demo_out = tmp_path / "demo-out"
    demo_res = runner.invoke(app, ["--demo", "--out", str(demo_out), "--format", "json"])
    assert demo_res.exit_code == 0, demo_res.output

    findings_file = demo_out / "findings.json"
    findings_data = json.loads(findings_file.read_text(encoding="utf-8"))
    assert len(findings_data["findings"]) == 18
    expected_tenant_id = findings_data["tenant_id"]

    rem_out = tmp_path / "remediation"
    rem_res = runner.invoke(
        app,
        ["remediate", "--findings", str(findings_file), "--out", str(rem_out)],
    )
    assert rem_res.exit_code == 0, rem_res.output

    ps_scripts = sorted(rem_out.glob("*.ps1"))
    assert len(ps_scripts) == 18

    manifest_path = rem_out / "remediation-index.md"
    assert manifest_path.is_file()
    manifest_text = manifest_path.read_text(encoding="utf-8")
    assert expected_tenant_id in manifest_text
    assert "DRY-RUN" in manifest_text

    seen_rem_ids: set[str] = set()
    for script_path in ps_scripts:
        text = script_path.read_text(encoding="utf-8")
        # Mandatory PowerShell 7 + safety guardrails on EVERY generated script
        assert "#Requires -Version 7.2" in text
        assert "[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]" in text
        assert "[switch]$Execute" in text
        assert "$WhatIfPreference = $true" in text
        assert "Get-MgContext" in text
        assert f"$ExpectedTenantId = '{expected_tenant_id}'" in text
        assert "Connect-MgGraph" in text
        assert "-Scopes" in text
        assert "PRE-FLIGHT IMPACT SUMMARY:" in text
        assert "ROLLBACK NOTES:" in text
        assert script_path.name in manifest_text
        # Zero em/en dashes in generated scripts
        assert "\u2014" not in text
        assert "\u2013" not in text

        for rem_id in REMEDIATION_SPECS:
            if f"_{rem_id}_" in script_path.name:
                seen_rem_ids.add(rem_id)

    # All 12 REM templates (REM-001 through REM-012) must be exercised by the demo
    assert seen_rem_ids == set(REMEDIATION_SPECS.keys())

    # Every finding ID must appear in remediation-index.md
    for finding in findings_data["findings"]:
        assert finding["finding_id"] in manifest_text


def test_remediate_rule_filter_and_error_handling(tmp_path: Path) -> None:
    demo_out = tmp_path / "demo"
    assert runner.invoke(app, ["--demo", "--out", str(demo_out), "--format", "json"]).exit_code == 0

    filtered_out = tmp_path / "rem-filtered"
    res = runner.invoke(
        app,
        [
            "remediate",
            "--findings",
            str(demo_out / "findings.json"),
            "--out",
            str(filtered_out),
            "--dry-run",
            "--rule",
            "NHI-002",
        ],
    )
    assert res.exit_code == 0, res.output
    scripts = sorted(filtered_out.glob("*.ps1"))
    assert len(scripts) == 2
    assert all("REM-002" in s.name for s in scripts)

    # Missing findings file -> exit 1
    bad_res = runner.invoke(
        app,
        [
            "remediate",
            "--findings",
            str(tmp_path / "missing.json"),
            "--out",
            str(tmp_path / "rem-bad"),
        ],
    )
    assert bad_res.exit_code == 1


def test_powershell_string_and_comment_escaping(tmp_path: Path) -> None:
    # Direct filter checks
    tricky = "O'Connor's App\n#>; Remove-Item -Recurse C:\\"
    escaped_str = ps_single_quote_escape(tricky)
    assert "\n" not in escaped_str
    assert "''" in escaped_str

    escaped_comment = ps_comment_escape(tricky)
    assert "#>" not in escaped_comment
    assert "<#" not in escaped_comment
    assert "\n" not in escaped_comment

    # End-to-end injection resistance inside generated PowerShell script
    demo_out = tmp_path / "demo"
    assert runner.invoke(app, ["--demo", "--out", str(demo_out), "--format", "json"]).exit_code == 0
    findings_file = demo_out / "findings.json"
    payload = json.loads(findings_file.read_text(encoding="utf-8"))
    payload["findings"] = [payload["findings"][0]]
    payload["findings"][0]["subject_name"] = "Malicious' #> $(Invoke-Expression 'bad')\nApp"
    findings_file.write_text(json.dumps(payload), encoding="utf-8")

    result = generate_remediations(findings_file, tmp_path / "out", dry_run=True)
    script_text = result.scripts[0].path.read_text(encoding="utf-8")

    # Single-quoted assignment must have doubled single quotes and no newline breakout
    assert "$SubjectName      = 'Malicious'' #> $(Invoke-Expression ''bad'') App'" in script_text
    # The <# ... #> block header must have exactly one opening <# and one closing #>
    header_section = script_text.split("[CmdletBinding")[0]
    assert header_section.count("<#") == 1
    assert header_section.count("#>") == 1


_MUTATING_CMDLET_RE = re.compile(r"^\s*(?:[$]\w+\s*=\s*)?(?:Add|New|Remove|Set|Update)-Mg\w+\b")


def test_every_mutating_cmdlet_is_guarded_by_should_process_and_params(tmp_path: Path) -> None:
    demo_out = tmp_path / "demo"
    assert runner.invoke(app, ["--demo", "--out", str(demo_out), "--format", "json"]).exit_code == 0

    rem_out = tmp_path / "remediation"
    result = generate_remediations(demo_out / "findings.json", rem_out, dry_run=True)

    for item in result.scripts:
        text = item.path.read_text(encoding="utf-8")
        # Strip the <# ... #> comment block so only executable script code is checked
        code_body = text.split("#>", maxsplit=1)[1]
        lines = code_body.splitlines()

        should_process_depth = 0
        brace_depth = 0
        should_process_stack: list[int] = []

        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            # Handle leading closing brace (e.g. `} elseif ($PSCmdlet.ShouldProcess(...)) {`)
            opens = line.count("{")
            closes = line.count("}")
            if stripped.startswith("}"):
                brace_depth -= 1
                closes -= 1
                while should_process_stack and brace_depth <= should_process_stack[-1]:
                    should_process_stack.pop()
                    should_process_depth -= 1

            if "$PSCmdlet.ShouldProcess" in line:
                should_process_stack.append(brace_depth)
                should_process_depth += 1

            if _MUTATING_CMDLET_RE.match(line):
                assert should_process_depth > 0, (
                    f"{item.filename}: mutating cmdlet not guarded by $PSCmdlet.ShouldProcess: "
                    f"{stripped}"
                )

            brace_depth += opens - closes
            while should_process_stack and brace_depth <= should_process_stack[-1]:
                should_process_stack.pop()
                should_process_depth -= 1

        # Mandatory parameters on scripts requiring ApplicationObjectId or NewOwnerObjectId
        rem_id = item.spec.remediation_id
        if rem_id in {"REM-004", "REM-005"}:
            assert "Mandatory = $true" in code_body
            assert "[string]$NewOwnerObjectId" in code_body
        if rem_id == "REM-005":
            assert "[string]$SponsorObjectId" in code_body
        if rem_id in {"REM-008", "REM-009", "REM-012"}:
            assert "Mandatory = $true" in code_body
            assert "[string]$ApplicationObjectId" in code_body

        # REM-008 must stage or require confirmation of a replacement before removing old secrets
        if rem_id == "REM-008":
            assert "[switch]$StageReplacement" in code_body
            assert "[switch]$ReplacementVerified" in code_body
            assert "Add-MgApplicationPassword" in code_body
            assert "if (-not $ReplacementVerified)" in code_body
            assert "if ($replacementCount -lt 1)" in code_body
            assert code_body.index("if (-not $ReplacementVerified)") < code_body.index(
                "Remove-MgApplicationPassword"
            )
            assert code_body.index("if ($replacementCount -lt 1)") < code_body.index(
                "Remove-MgApplicationPassword"
            )
