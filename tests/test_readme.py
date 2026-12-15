"""The README quotes the live score, so the two cannot drift."""

from pathlib import Path

from gha_permission_audit.rules import RULES
from gha_permission_audit.score import format_score, score_labelled

ROOT = Path(__file__).resolve().parents[1]


def test_readme_records_the_measured_score_and_every_rule() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    scored = format_score(score_labelled(ROOT / "samples" / "labelled"))
    assert scored in readme
    assert "gha-permission-audit score samples/labelled" in readme
    assert "Authorized use" in readme
    for rule_id in RULES:
        assert rule_id in readme
    for name in (
        "opaque-script-contents-write.yml",
        "unknown-oidc-action.yml",
        "push-ref-name.yml",
        "reusable-contents-write.yml",
        "github-script-contents-write.yml",
        "bracket-context.yml",
    ):
        assert name in readme
