"""Report serialization with sensitive-value masking."""

import html
import json
from collections import Counter
from pathlib import Path
from typing import TypedDict

from leakage_analyzer.models import Finding


class FindingRecord(TypedDict):
    rule_id: str
    category: str
    risk: str
    file_path: str
    line_number: int
    matched_value: str
    description: str


class ReportSummary(TypedDict):
    total_findings: int
    risk_counts: dict[str, int]


class Report(TypedDict):
    summary: ReportSummary
    findings: list[FindingRecord]


def mask_value(value: str) -> str:
    """Mask a detected value before including it in a report."""
    if len(value) <= 4:
        return "*" * len(value)
    return value[:2] + "*" * min(len(value) - 2, 20)


def finding_to_dict(finding: Finding) -> FindingRecord:
    return {
        "rule_id": finding.rule_id,
        "category": finding.category,
        "risk": finding.risk.value,
        "file_path": finding.file_path,
        "line_number": finding.line_number,
        "matched_value": mask_value(finding.matched_value),
        "description": finding.description,
    }


def build_report(findings: list[Finding]) -> Report:
    counts = Counter(finding.risk.value for finding in findings)
    return {
        "summary": {
            "total_findings": len(findings),
            "risk_counts": dict(sorted(counts.items())),
        },
        "findings": [finding_to_dict(item) for item in findings],
    }


def write_json_report(findings: list[Finding], output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(build_report(findings), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def write_html_report(findings: list[Finding], output: Path) -> None:
    report = build_report(findings)
    summary = report["summary"]
    rows = []
    for item in report["findings"]:
        cells = (
            item["risk"], item["category"], item["rule_id"],
            item["file_path"], item["line_number"],
            item["matched_value"], item["description"],
        )
        rows.append(
            "<tr>" + "".join(f"<td>{html.escape(str(cell))}</td>" for cell in cells) + "</tr>"
        )

    document = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Information Leakage Risk Report</title>
<style>
body {{ font-family: sans-serif; margin: 2rem; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #ccc; padding: .5rem; text-align: left; }}
th {{ background: #eee; }}
</style>
</head>
<body>
<h1>Information Leakage Risk Report</h1>
<p>Total findings: {summary["total_findings"]}</p>
<table>
<thead><tr><th>Risk</th><th>Category</th><th>Rule</th><th>File</th>
<th>Line</th><th>Masked value</th><th>Description</th></tr></thead>
<tbody>{''.join(rows)}</tbody>
</table>
</body>
</html>
"""
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(document, encoding="utf-8")
