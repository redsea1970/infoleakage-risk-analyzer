"""Command-line interface."""

import argparse
import sys
from pathlib import Path

from leakage_analyzer.reporting import write_html_report, write_json_report
from leakage_analyzer.rules import RULES
from leakage_analyzer.scanner import scan_directory


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="leakage-analyzer",
        description="Read-only information leakage risk analyzer.",
    )
    parser.add_argument("target", type=Path, help="Directory to scan")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("reports"),
        help="Directory for generated reports (default: reports)",
    )
    parser.add_argument(
        "--format",
        choices=("json", "html", "both"),
        default="both",
        help="Report format (default: both)",
    )
    parser.add_argument(
        "--exclude-rule",
        action="append",
        choices=[rule.rule_id for rule in RULES],
        default=[],
        metavar="RULE_ID",
        help="Exclude a detection rule; may be specified more than once",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()

    try:
        findings = scan_directory(
            args.target,
            excluded_rules=frozenset(args.exclude_rule),
        )
        if args.format in ("json", "both"):
            write_json_report(findings, args.output_dir / "leakage-report.json")
        if args.format in ("html", "both"):
            write_html_report(findings, args.output_dir / "leakage-report.html")
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    print(f"Files scanned: {args.target}")
    print(f"Findings: {len(findings)}")
    print(f"Reports: {args.output_dir.resolve()}")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())