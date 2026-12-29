import json
from pathlib import Path

import pytest

from leakage_analyzer.cli import main


def test_cli_generates_both_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "source"
    target.mkdir()
    (target / "notes.txt").write_text(
        "Contact: user@example.com", encoding="utf-8"
    )
    output = tmp_path / "reports"

    monkeypatch.setattr(
        "sys.argv",
        ["leakage-analyzer", str(target), "--output-dir", str(output)],
    )

    assert main() == 1
    assert (output / "leakage-report.json").exists()
    assert (output / "leakage-report.html").exists()

    report = json.loads(
        (output / "leakage-report.json").read_text(encoding="utf-8")
    )
    assert report["summary"]["total_findings"] == 1


def test_cli_returns_zero_for_clean_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "clean"
    target.mkdir()
    (target / "notes.txt").write_text(
        "Nothing sensitive here.", encoding="utf-8"
    )

    monkeypatch.setattr(
        "sys.argv",
        ["leakage-analyzer", str(target), "--output-dir", str(tmp_path / "reports")],
    )

    assert main() == 0


def test_cli_returns_two_for_invalid_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = tmp_path / "missing"

    monkeypatch.setattr(
        "sys.argv",
        ["leakage-analyzer", str(target)],
    )

    assert main() == 2
    assert "Error:" in capsys.readouterr().err
