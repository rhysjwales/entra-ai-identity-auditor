"""Public-safety hygiene tests: zero em/en dashes and zero personal data leaks."""

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = {
    ".venv",
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".hypothesis",
    ".tox",
    ".nox",
    "demo-output",
    "audit-output",
    "ci-demo-out",
    "dist",
    "build",
    "htmlcov",
}

SKIP_FILENAMES = {
    ".coverage",
    ".DS_Store",
    ".git",
}

SKIP_FILE_PREFIXES = (".coverage.",)

TEXT_SUFFIXES = {
    ".py",
    ".md",
    ".toml",
    ".json",
    ".yml",
    ".yaml",
    ".j2",
    ".txt",
    ".gitignore",
    "",
}

MIN_EXPECTED_TEXT_FILES = 20

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def _iter_repo_text_files() -> list[tuple[Path, str]]:
    files: list[tuple[Path, str]] = []
    for path in sorted(REPO_ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel_path = path.relative_to(REPO_ROOT)
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in rel_path.parts[:-1]):
            continue
        if path.name in SKIP_FILENAMES or path.name.startswith(SKIP_FILE_PREFIXES):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        raw = path.read_bytes()
        if b"\x00" in raw:
            continue
        try:
            content = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        files.append((path, content))
    return files


def test_repo_text_file_scan_covers_real_files() -> None:
    files = _iter_repo_text_files()
    rel_paths = {str(path.relative_to(REPO_ROOT)) for path, _ in files}
    assert len(files) > MIN_EXPECTED_TEXT_FILES, (
        f"Expected more than {MIN_EXPECTED_TEXT_FILES} repo text files, found {len(files)}"
    )
    assert ".gitignore" in rel_paths
    assert "LICENSE" in rel_paths
    assert "pyproject.toml" in rel_paths
    assert "README.md" in rel_paths
    assert ".coverage" not in rel_paths


def test_zero_em_or_en_dashes_across_repository() -> None:
    files = _iter_repo_text_files()
    assert len(files) > MIN_EXPECTED_TEXT_FILES, (
        f"Expected more than {MIN_EXPECTED_TEXT_FILES} repo text files, found {len(files)}"
    )
    offenders: list[str] = []
    for path, content in files:
        if "\u2014" in content or "\u2013" in content:
            offenders.append(str(path.relative_to(REPO_ROOT)))
    assert offenders == [], f"Em/en dashes found in: {offenders}"


def test_only_rfc2606_example_emails_exist_across_repository() -> None:
    files = _iter_repo_text_files()
    assert len(files) > MIN_EXPECTED_TEXT_FILES, (
        f"Expected more than {MIN_EXPECTED_TEXT_FILES} repo text files, found {len(files)}"
    )
    offenders: list[tuple[str, str]] = []
    for path, content in files:
        for match in EMAIL_RE.findall(content):
            if not match.lower().endswith(".example"):
                offenders.append((str(path.relative_to(REPO_ROOT)), match))
    assert offenders == [], f"Non-.example email addresses found: {offenders}"
