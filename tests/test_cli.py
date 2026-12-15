"""CLI exit codes and the three output formats."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gha_permission_audit.analyze import audit
from gha_permission_audit.cli import build_parser, main
from gha_permission_audit.models import Options
from gha_permission_audit.rules import RULES
from gha_permission_audit.score import format_score, score_labelled

ROOT = Path(__file__).resolve().parents[1]
VULN = ROOT / "samples" / "labelled" / "vulnerable"


def test_help_states_authorized_use(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main(["--help"])
    assert caught.value.code == 0
    help_text = capsys.readouterr().out
    assert "Authorized use" in help_text
    assert "Authorized use" in build_parser().format_help()


def test_fail_on_threshold(capsys: pytest.CaptureFixture[str]) -> None:
    secret = str(VULN / "secret-in-run.yml")
    missing = str(VULN / "missing-permissions.yml")
    assert main([secret, "--fail-on", "high"]) == 0
    assert main([secret, "--fail-on", "medium"]) == 1
    assert main([missing, "--fail-on", "none"]) == 0
    assert main([missing]) == 1
    capsys.readouterr()


def test_text_json_and_sarif(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    target = str(VULN / "contents-write-unused.yml")
    assert main([target]) == 1
    text = capsys.readouterr().out
    assert "GHA-PERM-003" in text
    assert "suggestion:" in text
    assert "contents: read" in text

    assert main([target, "--no-suggestions"]) == 1
    quiet = capsys.readouterr().out
    assert "GHA-PERM-003" in quiet
    assert "suggestion:" not in quiet

    output = tmp_path / "out.json"
    assert main([target, "--format", "json", "--output", str(output), "--fail-on", "none"]) == 0
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["findings"][0]["rule_id"] == "GHA-PERM-003"
    assert payload["findings"][0]["cwe"] == ["CWE-250"]
    assert payload["suggestions"][0]["confidence"] == "complete"

    sarif_path = tmp_path / "out.sarif"
    assert (
        main([target, "--format", "sarif", "--output", str(sarif_path), "--fail-on", "none"]) == 0
    )
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    result = sarif["runs"][0]["results"][0]
    assert result["ruleId"] == "GHA-PERM-003"
    assert result["level"] == "error"
    assert sarif["runs"][0]["properties"]["suggestions"]

    low = str(VULN / "invalid-permission-scope.yml")
    note_path = tmp_path / "note.sarif"
    assert main([low, "--format", "sarif", "--output", str(note_path), "--fail-on", "none"]) == 0
    note = json.loads(note_path.read_text(encoding="utf-8"))
    assert note["runs"][0]["results"][0]["level"] == "note"

    medium = str(VULN / "secret-in-run.yml")
    warning_path = tmp_path / "warning.sarif"
    assert (
        main([medium, "--format", "sarif", "--output", str(warning_path), "--fail-on", "none"]) == 0
    )
    warning = json.loads(warning_path.read_text(encoding="utf-8"))
    assert warning["runs"][0]["results"][0]["level"] == "warning"


def test_list_rules_and_score(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["list-rules"]) == 0
    listed = capsys.readouterr().out
    for rule_id in RULES:
        assert rule_id in listed

    assert main(["score", str(ROOT / "samples" / "labelled")]) == 0
    printed = capsys.readouterr().out.strip()
    assert printed == format_score(score_labelled(ROOT / "samples" / "labelled"))


def test_usage_errors(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert main([str(tmp_path / "missing.yml")]) == 2
    assert main([str(tmp_path)]) == 2
    assert main(["score", str(tmp_path)]) == 2
    capsys.readouterr()


def test_project_workflows_and_examples_are_clean() -> None:
    workflows = audit([ROOT / ".github" / "workflows", ROOT / "examples"], Options())
    assert workflows.findings == ()
    root = audit([ROOT], Options())
    assert root.findings == ()
