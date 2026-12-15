"""Known misses. These files are not part of the scored corpus."""

from pathlib import Path

from gha_permission_audit.analyze import audit
from gha_permission_audit.models import Options

LIMITS = Path(__file__).resolve().parents[1] / "samples" / "limits"


def _ids(name: str) -> set[str]:
    result = audit([LIMITS / name], Options())
    return {item.rule_id for item in result.findings}


def test_opaque_script_is_not_called_an_unused_contents_write() -> None:
    assert "GHA-PERM-003" not in _ids("opaque-script-contents-write.yml")


def test_unknown_oidc_action_is_not_called_unused() -> None:
    assert "GHA-PERM-004" not in _ids("unknown-oidc-action.yml")


def test_push_ref_name_is_not_script_injection() -> None:
    assert "GHA-INJ-001" not in _ids("push-ref-name.yml")


def test_reusable_callee_is_not_inlined() -> None:
    assert "GHA-PERM-003" not in _ids("reusable-contents-write.yml")


def test_github_script_keeps_the_job_partial() -> None:
    assert "GHA-PERM-003" not in _ids("github-script-contents-write.yml")


def test_bracket_syntax_is_not_detected() -> None:
    assert "GHA-INJ-001" not in _ids("bracket-context.yml")


def test_full_sha_of_a_known_bad_commit_is_not_a_pin_finding() -> None:
    assert "GHA-PIN-001" not in _ids("changed-files-sha.yml")
