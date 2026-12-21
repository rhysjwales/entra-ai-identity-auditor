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


_PS_SINGLE_QUOTE_DELIMS = frozenset({"'", "\u2018", "\u2019", "\u201a", "\u201b"})


def _simulate_ps7_single_quoted_assignment(line: str) -> str:
    """Simulate PowerShell 7 single-quote lexing on `$Var = '...'`.

    PowerShell 7 treats ASCII apostrophe and U+2018..U+201B as interchangeable
    single-quote delimiters; two consecutive single-quote delimiters inside a
    single-quoted literal represent an escaped literal quote, while a single
    delimiter terminates the literal. Fails with AssertionError on any breakout
    or trailing tokens.
    """
    assert "\r" not in line and "\n" not in line
    eq_idx = line.index("=")
    rhs = line[eq_idx + 1 :].strip()
    assert rhs and rhs[0] in _PS_SINGLE_QUOTE_DELIMS, f"Expected opening quote: {rhs!r}"

    i = 1
    decoded: list[str] = []
    closed_at: int | None = None
    while i < len(rhs):
        ch = rhs[i]
        if ch in _PS_SINGLE_QUOTE_DELIMS:
            if i + 1 < len(rhs) and rhs[i + 1] in _PS_SINGLE_QUOTE_DELIMS:
                decoded.append(ch)
                i += 2
                continue
            closed_at = i
            break
        decoded.append(ch)
        i += 1

    assert closed_at is not None, f"Unterminated single-quoted string: {rhs!r}"
    assert closed_at == len(rhs) - 1, (
        f"PowerShell single-quote breakout detected! Trailing code: {rhs[closed_at + 1 :]!r}"
    )
    return "".join(decoded)


def test_powershell_unicode_smart_quote_and_control_char_injection_blocked(
    tmp_path: Path,
) -> None:
    payloads = [
        "Payroll Bot\u2019; Write-Output PWNED; #",
        "Agent\u2018; Remove-Item -Recurse /; #",
        "Bot\u201a; Invoke-WebRequest https://attacker.example; #",
        "Bot\u201b; Start-Process calc; #",
        "Modifier\u02bc; Write-Output PWNED; #",
        "Prime\u2032; Write-Output PWNED; #",
        "LineBreak\u2028Write-Output PWNED\u2029Next\u0085Line",
        "NullAndBidi\x00\u200b\u202e#\u200b>PWNED",
        "Standard O'Reilly & Co",
    ]

    demo_out = tmp_path / "demo"
    assert runner.invoke(app, ["--demo", "--out", str(demo_out), "--format", "json"]).exit_code == 0
    base_payload = json.loads((demo_out / "findings.json").read_text(encoding="utf-8"))

    for idx, malicious in enumerate(payloads):
        escaped = ps_single_quote_escape(malicious)
        # No raw Unicode smart quotes, quote-like primes, or control/line-break chars remain
        for forbidden in (
            "\u2018",
            "\u2019",
            "\u201a",
            "\u201b",
            "\u02bc",
            "\u2032",
            "\r",
            "\n",
            "\x00",
            "\u0085",
            "\u2028",
            "\u2029",
            "\u200b",
            "\u202e",
        ):
            assert forbidden not in escaped

        escaped_comment = ps_comment_escape(malicious)
        assert "#>" not in escaped_comment
        assert "<#" not in escaped_comment
        for forbidden_ctrl in ("\r", "\n", "\x00", "\u0085", "\u2028", "\u2029", "\u200b", "\u202e"):
            assert forbidden_ctrl not in escaped_comment

        case_findings = tmp_path / f"findings_{idx}.json"
        payload = json.loads(json.dumps(base_payload))
        payload["findings"] = [payload["findings"][0]]
        payload["findings"][0]["subject_name"] = malicious
        case_findings.write_text(json.dumps(payload), encoding="utf-8")

        result = generate_remediations(case_findings, tmp_path / f"out_{idx}", dry_run=True)
        script_text = result.scripts[0].path.read_text(encoding="utf-8")

        # Locate the $SubjectName assignment line and verify strict PS7 single-quote lexing
        subject_lines = [
            ln for ln in script_text.splitlines() if ln.lstrip().startswith("$SubjectName")
        ]
        assert len(subject_lines) == 1
        decoded = _simulate_ps7_single_quoted_assignment(subject_lines[0])
        assert decoded  # non-empty literal value preserved safely

        # Comment block still cleanly delimited with exactly one <# and one #>
        header_section = script_text.split("[CmdletBinding")[0]
        assert header_section.count("<#") == 1
        assert header_section.count("#>") == 1


def test_secret_rotation_scripts_capture_and_handle_secret_text_safely(tmp_path: Path) -> None:
    demo_out = tmp_path / "demo"
    assert runner.invoke(app, ["--demo", "--out", str(demo_out), "--format", "json"]).exit_code == 0

    rem_out = tmp_path / "remediation"
    result = generate_remediations(demo_out / "findings.json", rem_out, dry_run=True)

    rem008_scripts = [s for s in result.scripts if s.spec.remediation_id == "REM-008"]
    rem012_scripts = [s for s in result.scripts if s.spec.remediation_id == "REM-012"]
    assert rem008_scripts, "Expected at least one REM-008 script"
    assert rem012_scripts, "Expected at least one REM-012 script"

    for item in [*rem008_scripts, *rem012_scripts]:
        text = item.path.read_text(encoding="utf-8")
        assert "$created = Add-MgApplicationPassword" in text
        assert "$created.SecretText" in text
        assert "ONLY ONCE" in text
        assert "Azure Key Vault" in text
        assert "approved password manager" in text
        assert "Do NOT write SecretText to disk" in text
        assert "ConvertTo-SecureString" in text
        assert "$secretText = $null" in text
        assert "$created.SecretText = $null" in text
        assert "Remove-Variable" in text
        # Must not echo plaintext SecretText to host/output
        assert "Write-Host $secretText" not in text
        assert "Write-Output $secretText" not in text


def test_remediation_index_escapes_markdown_table_pipes_and_newlines(tmp_path: Path) -> None:
    demo_out = tmp_path / "demo"
    assert runner.invoke(app, ["--demo", "--out", str(demo_out), "--format", "json"]).exit_code == 0
    findings_file = demo_out / "findings.json"
    payload = json.loads(findings_file.read_text(encoding="utf-8"))
    payload["findings"] = [payload["findings"][0]]
    payload["findings"][0]["subject_name"] = "Pipe | Name\nBrokenRow"
    findings_file.write_text(json.dumps(payload), encoding="utf-8")

    result = generate_remediations(findings_file, tmp_path / "out", dry_run=True)
    manifest = result.manifest_path.read_text(encoding="utf-8")
    assert "Pipe \\| Name BrokenRow" in manifest
    assert "\nBrokenRow" not in manifest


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
