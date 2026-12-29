"""Read-only filesystem scanner."""

import os
from pathlib import Path

from leakage_analyzer.models import Finding
from leakage_analyzer.rules import RULES

DEFAULT_MAX_FILE_SIZE = 2 * 1024 * 1024
IGNORED_DIRS = {".git", ".venv", "__pycache__", "node_modules"}
TEXT_EXTENSIONS = {
    ".txt", ".md", ".py", ".json", ".yaml", ".yml", ".toml",
    ".ini", ".cfg", ".conf", ".env", ".xml", ".csv", ".html",
    ".js", ".ts", ".ps1", ".bat", ".sh", ".sql",
}


def scan_file(
    path: Path,
    max_file_size: int = DEFAULT_MAX_FILE_SIZE,
    excluded_rules: frozenset[str] = frozenset(),
) -> list[Finding]:
    """Scan one text file without modifying it."""
    try:
        if path.is_symlink() or not path.is_file():
            return []
        if path.stat().st_size > max_file_size:
            return []
        if path.suffix.lower() not in TEXT_EXTENSIONS and path.name != ".env":
            return []
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    findings: list[Finding] = []
    for line_number, line in enumerate(content.splitlines(), start=1):
        for rule in RULES:
            if rule.rule_id in excluded_rules:
                continue
            for match in rule.pattern.finditer(line):
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        risk=rule.risk,
                        file_path=str(path),
                        line_number=line_number,
                        matched_value=match.group(0),
                        description=rule.description,
                    )
                )
    return findings


def scan_directory(
    root: Path,
    max_file_size: int = DEFAULT_MAX_FILE_SIZE,
    excluded_rules: frozenset[str] = frozenset(),
) -> list[Finding]:
    """Recursively scan supported files, skipping excluded directories."""
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Scan target is not a directory: {root}")

    findings: list[Finding] = []
    for current_dir, directories, filenames in os.walk(root):
        directories[:] = [
            name for name in directories
            if name not in IGNORED_DIRS
            and not (Path(current_dir) / name).is_symlink()
        ]
        for filename in filenames:
            findings.extend(
                scan_file(
                    Path(current_dir) / filename,
                    max_file_size,
                    excluded_rules,
                )
            )
    return findings
