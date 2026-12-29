import json
from pathlib import Path

import pytest

from leakage_analyzer.models import RiskLevel
from leakage_analyzer.reporting import (
    build_report,
    mask_value,
    write_html_report,
    write_json_report,
)
from leakage_analyzer.scanner import scan_directory, scan_file


def test_detects_email_and_password(tmp_path: Path) -> None:
    source = tmp_path / "config.env"
    source.write_text(
        'EMAIL=admin@example.com\nPASSWORD="secret-password"\n',
        encoding="utf-8",
    )

    findings = scan_file(source)

    assert {item.rule_id for item in findings} == {"EMAIL", "PASSWORD"}
    assert any(item.risk == RiskLevel.MEDIUM for item in findings)
    assert any(item.risk == RiskLevel.HIGH for item in findings)


def test_detects_private_key_and_api_token(tmp_path: Path) -> None:
    source = tmp_path / "settings.py"
    source.write_text(
        'PRIVATE_KEY = "-----BEGIN RSA PRIVATE KEY-----"\n'
        'api_key = "abcdefghijklmnop1234"\n',
        encoding="utf-8",
    )

    findings = scan_file(source)

    assert {item.rule_id for item in findings} == {"PRIVATE_KEY", "API_TOKEN"}
    assert any(item.risk == RiskLevel.CRITICAL for item in findings)


def test_detects_email_line_number(tmp_path: Path) -> None:
    source = tmp_path / "notes.txt"
    source.write_text("ordinary text\ncontact: user@example.org\n", encoding="utf-8")

    findings = scan_file(source)

    assert len(findings) == 1
    assert findings[0].line_number == 2


def test_ignores_unsupported_extension(tmp_path: Path) -> None:
    source = tmp_path / "image.png"
    source.write_text("user@example.com", encoding="utf-8")

    assert scan_file(source) == []


def test_ignores_oversized_file(tmp_path: Path) -> None:
    source = tmp_path / "large.txt"
    source.write_text("user@example.com", encoding="utf-8")

    assert scan_file(source, max_file_size=4) == []


def test_scan_directory_skips_venv(tmp_path: Path) -> None:
    (tmp_path / "visible.txt").write_text("user@example.com", encoding="utf-8")
    hidden = tmp_path / ".venv"
    hidden.mkdir()
    (hidden / "hidden.txt").write_text("hidden@example.com", encoding="utf-8")

    findings = scan_directory(tmp_path)

    assert len(findings) == 1
    assert findings[0].file_path.endswith("visible.txt")


def test_scan_directory_rejects_missing_path(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not a directory"):
        scan_directory(tmp_path / "missing")


def test_scan_does_not_modify_source(tmp_path: Path) -> None:
    source = tmp_path / "source.txt"
    original = "contact: user@example.com"
    source.write_text(original, encoding="utf-8")

    scan_file(source)

    assert source.read_text(encoding="utf-8") == original


def test_mask_value() -> None:
    assert mask_value("abcd") == "****"
    assert mask_value("secret-value") == "se" + "*" * 10


def test_report_contains_masked_values_only() -> None:
    source = Path("config.env")
    from leakage_analyzer.models import Finding

    finding = Finding(
        rule_id="API_TOKEN",
        category="credential",
        risk=RiskLevel.HIGH,
        file_path=str(source),
        line_number=1,
        matched_value="abcdefghijklmnop",
        description="Potential API token assignment",
    )

    report = build_report([finding])

    assert report["summary"]["total_findings"] == 1
    assert report["findings"][0]["matched_value"] == "ab" + "*" * 14
    assert "abcdefghijklmnop" not in json.dumps(report)


def test_writes_json_report(tmp_path: Path) -> None:
    output = tmp_path / "reports" / "report.json"

    write_json_report([], output)

    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["summary"]["total_findings"] == 0
    assert data["findings"] == []


def test_writes_html_report(tmp_path: Path) -> None:
    output = tmp_path / "reports" / "report.html"

    write_html_report([], output)

    content = output.read_text(encoding="utf-8")
    assert "<title>Information Leakage Risk Report</title>" in content
    assert "Total findings: 0" in content


def test_scan_directory_excludes_selected_rule(tmp_path: Path) -> None:
    source = tmp_path / "secrets.env"
    source.write_text(
        'EMAIL=admin@example.com\nPASSWORD="secret-password"\n',
        encoding="utf-8",
    )

    findings = scan_directory(
        tmp_path,
        excluded_rules=frozenset({"EMAIL"}),
    )

    assert {item.rule_id for item in findings} == {"PASSWORD"}
