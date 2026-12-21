"""Tests for the static, zero-upload GitHub Pages demo showcase generator."""

import importlib.util
import re
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

from entra_ai_audit import __version__
from entra_ai_audit.engine.diff import compute_diff
from entra_ai_audit.engine.runner import run_audit
from entra_ai_audit.ingest.loader import load_demo_snapshot, load_remediated_snapshot
from entra_ai_audit.mappings import (
    NIST_NCCOE_CAPABILITY_AREAS,
    OWASP_AGENTIC_2026_CONTROLS,
    RULE_CONTROL_MAPPINGS,
)
from entra_ai_audit.reporting.html_renderer import STRICT_CSP_CONTENT

REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD_SCRIPT = REPO_ROOT / "scripts" / "build_demo_site.py"

EXPECTED_FILES = (
    "index.html",
    "report.html",
    "diff.html",
    "findings.json",
    "findings.csv",
    "report.md",
    "diff.md",
)

ALLOWED_EXTERNAL_PREFIXES = (
    "https://github.com/rhysjwales",
    "https://rhysj.wales",
)

ALLOWED_INTEGRATION_HREFS = frozenset(
    {
        "/work/",
        "../ai-identity-risk-check/",
    }
)


class _AssetAndLinkParser(HTMLParser):
    """Collect href/src attributes and element tags for strict static-site verification."""

    def __init__(self) -> None:
        super().__init__()
        self.anchors: list[str] = []
        self.anchor_links: list[tuple[str, str]] = []
        self.links: list[dict[str, str]] = []
        self.imgs: list[str] = []
        self.scripts: list[dict[str, str]] = []
        self.event_handlers: list[tuple[str, str]] = []
        self.csp_values: list[str] = []
        self._active_anchor_href: str | None = None
        self._active_anchor_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower_tag = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        for key in attr_map:
            if key.startswith("on"):
                self.event_handlers.append((lower_tag, key))

        if lower_tag == "script":
            self.scripts.append(attr_map)
        elif lower_tag == "a" and "href" in attr_map:
            self.anchors.append(attr_map["href"])
            self._active_anchor_href = attr_map["href"]
            self._active_anchor_text = []
        elif lower_tag == "link":
            self.links.append(attr_map)
        elif lower_tag == "img" and "src" in attr_map:
            self.imgs.append(attr_map["src"])
        elif (
            lower_tag == "meta"
            and attr_map.get("http-equiv", "").lower() == "content-security-policy"
        ):
            self.csp_values.append(attr_map.get("content", ""))

    def handle_data(self, data: str) -> None:
        if self._active_anchor_href is not None:
            self._active_anchor_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._active_anchor_href is not None:
            text = " ".join("".join(self._active_anchor_text).split())
            self.anchor_links.append((self._active_anchor_href, text))
            self._active_anchor_href = None
            self._active_anchor_text = []


@pytest.fixture(scope="module")
def built_demo_site(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Run scripts/build_demo_site.py once per module into a temporary directory."""
    out_dir = tmp_path_factory.mktemp("demo-site")
    proc = subprocess.run(
        [sys.executable, str(BUILD_SCRIPT), "--out", str(out_dir)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"build_demo_site.py failed:\n{proc.stdout}\n{proc.stderr}"
    return out_dir


def _is_allowed_external_url(url: str) -> bool:
    for prefix in ALLOWED_EXTERNAL_PREFIXES:
        if url == prefix or url.startswith(f"{prefix}/"):
            return True
    return False


def test_build_demo_site_generates_all_expected_artefacts(built_demo_site: Path) -> None:
    for filename in EXPECTED_FILES:
        path = built_demo_site / filename
        assert path.is_file(), f"Missing expected generated file: {filename}"
        assert path.stat().st_size > 0, f"Generated file is empty: {filename}"


def test_html_pages_enforce_strict_csp_zero_js_and_zero_external_assets(
    built_demo_site: Path,
) -> None:
    url_re = re.compile(r"https?://[^\s\"'<>()]+", flags=re.IGNORECASE)

    for html_name in ("index.html", "report.html", "diff.html"):
        html = (built_demo_site / html_name).read_text(encoding="utf-8")
        parser = _AssetAndLinkParser()
        parser.feed(html)

        # Strict CSP meta tag present
        assert STRICT_CSP_CONTENT in parser.csp_values, f"Strict CSP missing in {html_name}"

        # Zero JavaScript
        assert parser.scripts == [], f"<script> tag found in {html_name}"
        assert "<script" not in html.lower(), f"Literal <script found in {html_name}"
        assert parser.event_handlers == [], (
            f"Inline event handlers found in {html_name}: {parser.event_handlers}"
        )
        assert re.search(r"\son[a-z]+\s*=", html, flags=re.IGNORECASE) is None

        # Zero external stylesheet, script or image loads; inline SVG favicon present
        favicons = [
            link.get("href", "") for link in parser.links if link.get("rel", "").lower() == "icon"
        ]
        assert any(href.startswith("data:image/svg+xml,") for href in favicons), (
            f"Missing inline data:image/svg+xml favicon in {html_name}"
        )
        for link in parser.links:
            href = link.get("href", "")
            assert not href.lower().startswith(("http://", "https://")), (
                f"External <link> resource forbidden in {html_name}: {href}"
            )
        for src in parser.imgs:
            assert not src.lower().startswith(("http://", "https://")), (
                f"External <img> resource forbidden in {html_name}: {src}"
            )

        # Zero CSS url(http...) remote loads
        assert re.search(r"url\(\s*['\"]?https?://", html, flags=re.IGNORECASE) is None

        # Only allowed external URLs anywhere in HTML
        for found_url in url_re.findall(html):
            assert _is_allowed_external_url(found_url), (
                f"Disallowed external URL in {html_name}: {found_url}"
            )


def test_zero_em_or_en_dashes_in_all_generated_files(built_demo_site: Path) -> None:
    forbidden_entities = ("&mdash;", "&ndash;", "&#8212;", "&#8211;", "&#x2014;", "&#x2013;")
    for path in sorted(built_demo_site.iterdir()):
        if not path.is_file():
            continue
        content = path.read_text(encoding="utf-8")
        assert "\u2014" not in content, f"Em dash (U+2014) found in {path.name}"
        assert "\u2013" not in content, f"En dash (U+2013) found in {path.name}"
        lower_content = content.lower()
        for entity in forbidden_entities:
            assert entity not in lower_content, f"Dash entity '{entity}' found in {path.name}"


def test_all_relative_links_resolve_to_generated_files(built_demo_site: Path) -> None:
    site_root = built_demo_site.resolve()
    for html_name in ("index.html", "report.html", "diff.html"):
        html = (built_demo_site / html_name).read_text(encoding="utf-8")
        parser = _AssetAndLinkParser()
        parser.feed(html)

        for href in parser.anchors:
            if not href or href.startswith("#"):
                continue
            if href.lower().startswith(("http://", "https://")):
                assert _is_allowed_external_url(href), (
                    f"Disallowed external href in {html_name}: {href}"
                )
                continue
            if html_name == "index.html" and href in ALLOWED_INTEGRATION_HREFS:
                continue
            assert href.startswith("./"), (
                f"Internal link '{href}' in {html_name} must be strictly relative ('./...')"
            )
            target_part = href.split("#", 1)[0].split("?", 1)[0]
            resolved = (built_demo_site / target_part).resolve()
            assert resolved.parent == site_root, (
                f"Relative href '{href}' in {html_name} escapes output directory"
            )
            assert resolved.is_file(), (
                f"Relative href '{href}' in {html_name} does not resolve to a generated file"
            )


def test_index_site_integration_links(built_demo_site: Path) -> None:
    index_html = (built_demo_site / "index.html").read_text(encoding="utf-8")
    parser = _AssetAndLinkParser()
    parser.feed(index_html)

    # Top-bar root-relative back link to rhysj.wales /work/
    work_links = [text for href, text in parser.anchor_links if href == "/work/"]
    assert work_links, 'Missing top-bar link href="/work/" in index.html'
    assert any("Back to rhysj.wales" in text for text in work_links), (
        f'Expected "Back to rhysj.wales" text on href="/work/", got: {work_links}'
    )
    assert 'href="/work/">&larr; Back to rhysj.wales</a>' in index_html

    # Parent-relative cross-link to companion AI & Identity Risk Check tool
    cross_links = [
        text for href, text in parser.anchor_links if href == "../ai-identity-risk-check/"
    ]
    assert cross_links, 'Missing cross-link href="../ai-identity-risk-check/" in index.html'
    assert any("AI & Identity Risk Check" in text for text in cross_links), (
        f'Expected "AI & Identity Risk Check" text on cross-link, got: {cross_links}'
    )
    assert (
        'href="../ai-identity-risk-check/">Launch AI &amp; Identity Risk Check &rarr;</a>'
        in index_html
    )

    # Footer links preserved
    assert "https://rhysj.wales" in parser.anchors
    assert "https://github.com/rhysjwales" in parser.anchors

    # All same-folder artefact links present and resolving cleanly
    for filename in EXPECTED_FILES:
        rel_href = f"./{filename}"
        assert rel_href in parser.anchors, f"Missing relative link '{rel_href}' in index.html"
        assert (built_demo_site / filename).is_file()


def test_index_metric_pills_and_content_match_real_engine_outputs(
    built_demo_site: Path,
) -> None:
    demo_report = run_audit(load_demo_snapshot())
    remediated_report = run_audit(load_remediated_snapshot())
    diff_report = compute_diff(demo_report, remediated_report)

    index_html = (built_demo_site / "index.html").read_text(encoding="utf-8")

    # Hero & live metric pills derived from real engine outputs
    assert "AI Identity Threat Auditor" in index_html
    assert f"{demo_report.risk_summary.total_findings} Findings" in index_html
    assert (
        f"{diff_report.baseline_risk_score} -&gt; {diff_report.current_risk_score} Risk Score Delta"
        in index_html
    )
    assert (
        f"Grade {diff_report.baseline_grade} -&gt; Grade {diff_report.current_grade} "
        f"({diff_report.score_delta} pts)" in index_html
    )
    assert f"{len(RULE_CONTROL_MAPPINGS)} Modular Hygiene Rules" in index_html
    assert "100% Offline CLI" in index_html

    # Zero-upload security callout
    assert 'Why there is no "Drop JSON here" box' in index_html
    assert "Severn Valley Logistics Ltd" in index_html

    # Real REM-001 dry-run PowerShell remediation preview
    assert "$WhatIfPreference = $true" in index_html
    assert "Break-AgentDelegationChain" in index_html
    assert "REM-001" in index_html

    # Real SHA-256 hash-chained Reset Guard ledger preview (approved + denied + verified)
    assert "Hash Chain Verified: VALID" in index_html
    assert "admin.ops@severnvalleylogistics.example" in index_html
    assert "admin.security@severnvalleylogistics.example" in index_html
    assert "APPROVED" in index_html
    assert "DENIED" in index_html

    # Verified governance frameworks (no invented SP 1800 IDs)
    assert "OWASP Top 10 for Agentic Applications (2026)" in index_html
    for code in OWASP_AGENTIC_2026_CONTROLS:
        assert code in index_html
    for area in NIST_NCCOE_CAPABILITY_AREAS:
        assert area.replace("&", "&amp;") in index_html
    assert "SP 1800-" not in index_html
    assert "UK Cyber Essentials v3.3 / IASME Danzell" in index_html


def test_site_report_and_diff_copies_include_back_to_demo_hub_nav(
    built_demo_site: Path,
) -> None:
    report_html = (built_demo_site / "report.html").read_text(encoding="utf-8")
    diff_html = (built_demo_site / "diff.html").read_text(encoding="utf-8")

    for page_name, html in (("report.html", report_html), ("diff.html", diff_html)):
        assert "Back to Demo Hub" in html, f"Missing Back to Demo Hub link in {page_name}"
        assert 'href="./index.html"' in html, f"Missing ./index.html link in {page_name}"
        assert "https://github.com/rhysjwales" in html
        assert "https://rhysj.wales" in html

    # Real report & diff numbers intact
    assert "Attack-Path and Blast-Radius Graph" in report_html
    assert "97 (Grade F) -&gt; 3 (Grade A), -94 pts" in diff_html


def test_pluralise_helper_and_rendered_counts(built_demo_site: Path) -> None:
    spec = importlib.util.spec_from_file_location("build_demo_site", BUILD_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["build_demo_site"] = module
    spec.loader.exec_module(module)

    assert module.pluralise(0, "regression") == "0 regressions"
    assert module.pluralise(1, "regression") == "1 regression"
    assert module.pluralise(-1, "pt") == "-1 pt"
    assert module.pluralise(2, "regression") == "2 regressions"
    assert module.pluralise(1, "identity", "identities") == "1 identity"
    assert module.pluralise(2, "identity", "identities") == "2 identities"

    index_html = (built_demo_site / "index.html").read_text(encoding="utf-8")

    # Hero delta pill and diff card use singular "1 regression"
    assert "31 remediated, 1 regression" in index_html
    assert "1 newly introduced regression flagged (0 Critical/High)" in index_html

    # Guard against grammatical pluralisation bugs for any count of 1
    bad_singular_re = re.compile(
        r"\b1\s+(regressions|findings|records|chains|points|pts|rules|"
        r"blueprints|principals|identities)\b",
        flags=re.IGNORECASE,
    )
    assert bad_singular_re.search(index_html) is None, (
        f"Incorrect pluralisation after 1 found in index.html: {bad_singular_re.findall(index_html)}"
    )


def test_code_previews_scroll_or_wrap_without_clipped_parents(built_demo_site: Path) -> None:
    index_html = (built_demo_site / "index.html").read_text(encoding="utf-8")
    style_match = re.search(r"<style>(.*?)</style>", index_html, flags=re.DOTALL)
    assert style_match is not None, "Missing inline <style> block in index.html"
    css = style_match.group(1)

    def _rule_body(selector: str) -> str:
        match = re.search(
            rf"{re.escape(selector)}\s*\{{([^}}]+)\}}",
            css,
            flags=re.DOTALL,
        )
        assert match is not None, f"Missing CSS rule for selector: {selector}"
        return match.group(1)

    # Every <pre> rule must allow horizontal scrolling and wrap sensibly without mid-word breaks
    for selector in (".code-window pre", ".cmd-card pre"):
        body = _rule_body(selector)
        assert re.search(r"overflow-x\s*:\s*auto", body), f"{selector} must set overflow-x: auto"
        assert re.search(r"white-space\s*:\s*pre-wrap", body), (
            f"{selector} must set white-space: pre-wrap"
        )
        assert re.search(r"overflow-wrap\s*:\s*(anywhere|break-word)", body), (
            f"{selector} must set overflow-wrap: anywhere or break-word"
        )
        assert re.search(r"word-break\s*:\s*normal", body), (
            f"{selector} must set word-break: normal so command names never break mid-word"
        )

    # No wrapper around <pre> may clip horizontally via overflow: hidden or overflow-x: hidden
    for parent_selector in (".evidence-console", ".code-window", ".cmd-card"):
        body = _rule_body(parent_selector)
        assert re.search(r"overflow(?:-x)?\s*:\s*hidden", body) is None, (
            f"{parent_selector} must not clip child <pre> elements with overflow: hidden"
        )

    # Verify quickstart command names, ledger label-value pairing, and footer separators
    assert "entra-ai-audit scan \\" in index_html
    assert "<dt>Target:</dt>\n                      <dd><code>" in index_html
    footer_sep_body = _rule_body(".footer-sep")
    assert re.search(r"padding\s*:", footer_sep_body), (
        ".footer-sep must define explicit spacing around footer separators"
    )


def test_auditor_version_matches_package_version_everywhere(built_demo_site: Path) -> None:
    expected = f"v{__version__}"
    for page in ("index.html", "report.html", "diff.html", "report.md", "diff.md"):
        content = (built_demo_site / page).read_text(encoding="utf-8")
        assert expected in content, f"Expected package version '{expected}' in {page}"
        assert "v1.2.0" not in content, f"Stale version v1.2.0 found in {page}"


def test_report_and_diff_wrap_every_table_in_table_scroll(built_demo_site: Path) -> None:
    for page in ("report.html", "diff.html"):
        html = (built_demo_site / page).read_text(encoding="utf-8")
        style_match = re.search(r"<style>(.*?)</style>", html, flags=re.DOTALL)
        assert style_match is not None, f"Missing <style> block in {page}"
        css = style_match.group(1)

        ts_match = re.search(r"\.table-scroll\s*\{([^}]+)\}", css, flags=re.DOTALL)
        assert ts_match is not None, f"Missing .table-scroll CSS rule in {page}"
        ts_body = ts_match.group(1)
        assert re.search(r"max-width\s*:\s*100%", ts_body), (
            f".table-scroll must set max-width: 100% in {page}"
        )
        assert re.search(r"overflow-x\s*:\s*auto", ts_body), (
            f".table-scroll must set overflow-x: auto in {page}"
        )

        # Every <table> must be immediately preceded by a <div class="table-scroll" ...>
        table_count = len(re.findall(r"<table\b", html))
        wrapped_count = len(
            re.findall(r'<div class="table-scroll"[^>]*>\s*<table\b', html, flags=re.DOTALL)
        )
        assert table_count > 0, f"Expected at least one table in {page}"
        assert wrapped_count == table_count, (
            f"All {table_count} tables in {page} must be wrapped in <div class=\"table-scroll\"> "
            f"(only {wrapped_count} wrapped)"
        )
