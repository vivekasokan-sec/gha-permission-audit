"""Severities, suggestions, and the cases the corpus does not pin down."""

from __future__ import annotations

from pathlib import Path

from gha_permission_audit.analyze import audit
from gha_permission_audit.catalog import lookup_action
from gha_permission_audit.commands import analyze_run
from gha_permission_audit.expressions import expression_is_boolean, untrusted_paths
from gha_permission_audit.models import Options, Severity
from gha_permission_audit.scopes import expand_permissions, format_permissions

ROOT = Path(__file__).resolve().parents[1]
VULN = ROOT / "samples" / "labelled" / "vulnerable"
CLEAN = ROOT / "samples" / "labelled" / "clean"


def _severity(relative: Path, rule_id: str, options: Options | None = None) -> Severity:
    result = audit([relative], options or Options())
    matches = [item for item in result.findings if item.rule_id == rule_id]
    assert len(matches) == 1, [(item.rule_id, item.message) for item in result.findings]
    return matches[0].severity


def test_checkout_severity_depends_on_the_guard() -> None:
    assert _severity(VULN / "pr-target-head-checkout.yml", "GHA-CHK-001") is Severity.CRITICAL
    assert _severity(VULN / "pr-target-same-repo-guard.yml", "GHA-CHK-001") is Severity.HIGH


def test_secret_severity_depends_on_the_event() -> None:
    assert _severity(VULN / "secret-in-run.yml", "GHA-SEC-001") is Severity.MEDIUM
    assert _severity(VULN / "secret-in-run-pr-target.yml", "GHA-SEC-001") is Severity.HIGH
    assert _severity(VULN / "tojson-secrets.yml", "GHA-SEC-002") is Severity.CRITICAL
    assert (
        _severity(VULN / "secrets-with-untrusted-checkout.yml", "GHA-SEC-003") is Severity.CRITICAL
    )
    assert _severity(VULN / "secrets-inherit-pr-target.yml", "GHA-SEC-004") is Severity.HIGH


def test_other_severity_overrides() -> None:
    assert _severity(VULN / "packages-write-unused.yml", "GHA-PERM-005") is Severity.HIGH
    assert _severity(VULN / "labeler-issues-write.yml", "GHA-PERM-005") is Severity.MEDIUM
    assert _severity(VULN / "actions-write-with-upload.yml", "GHA-PERM-005") is Severity.HIGH
    assert _severity(VULN / "self-hosted-pull-request.yml", "GHA-RUN-001") is Severity.HIGH
    assert (
        _severity(
            VULN / "self-hosted-pull-request.yml",
            "GHA-RUN-001",
            Options(repo_visibility="private"),
        )
        is Severity.MEDIUM
    )
    invalid = audit([VULN / "invalid-permission-scope.yml"], Options())
    syntax = [item for item in invalid.findings if item.rule_id == "GHA-PERM-009"]
    assert len(syntax) == 2
    assert all(item.severity is Severity.LOW for item in syntax)
    assert _severity(VULN / "bad-suppression.yml", "GHA-SUP-001") is Severity.LOW
    assert _severity(VULN / "invalid-yaml.yml", "GHA-PARSE-001") is Severity.HIGH


def test_empty_permissions_suggests_contents_read() -> None:
    result = audit([CLEAN / "empty-permissions-checkout.yml"], Options())
    assert result.findings == ()
    assert len(result.suggestions) == 1
    suggestion = result.suggestions[0]
    assert suggestion.confidence == "complete"
    assert suggestion.permissions == {"contents": "read"}


def test_stale_suggestion_includes_the_readme_scopes() -> None:
    result = audit([CLEAN / "stale-delete-branch.yml"], Options())
    assert result.findings == ()
    assert result.suggestions[0].permissions == {
        "actions": "write",
        "contents": "write",
        "issues": "write",
        "pull-requests": "write",
    }


def test_job_permissions_replace_the_workflow_block() -> None:
    result = audit([CLEAN / "job-overrides-workflow-write.yml"], Options())
    assert result.findings == ()
    assert result.suggestions[0].permissions == {"contents": "read"}


def test_fork_equals_true_does_not_lower_checkout(tmp_path: Path) -> None:
    path = tmp_path / "fork.yml"
    path.write_text(
        """
name: fork true
on: pull_request_target
permissions: {}
jobs:
  build:
    if: github.event.pull_request.head.repo.fork == true
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: make test
""",
        encoding="utf-8",
    )
    assert _severity(path, "GHA-CHK-001") is Severity.CRITICAL


def test_previous_line_suppression_and_wrong_rule(tmp_path: Path) -> None:
    path = tmp_path / "suppress.yml"
    path.write_text(
        """
name: previous line
on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      # gha-permission-audit: suppress GHA-PIN-001 reason=mirror retags after review
      - uses: actions/checkout@v4
      - run: python -m pytest
""",
        encoding="utf-8",
    )
    assert audit([path], Options()).findings == ()

    missed = tmp_path / "wrong-rule.yml"
    missed.write_text(
        """
name: wrong rule
on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4 # gha-permission-audit: suppress GHA-PERM-001 reason=other rule
      - run: python -m pytest
""",
        encoding="utf-8",
    )
    rules = {item.rule_id for item in audit([missed], Options()).findings}
    assert rules == {"GHA-PIN-001"}


def test_suppression_of_the_suppression_rule_does_not_apply(tmp_path: Path) -> None:
    path = tmp_path / "nope.yml"
    path.write_text(
        """
# gha-permission-audit: suppress GHA-SUP-001 reason=this must not hide a bad comment
# gha-permission-audit: suppress
name: still reported
on: push
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
""",
        encoding="utf-8",
    )
    rules = [item.rule_id for item in audit([path], Options()).findings]
    assert rules == ["GHA-SUP-001"]


def test_permissions_string_other_than_read_or_write_all_is_invalid(tmp_path: Path) -> None:
    path = tmp_path / "bad.yml"
    path.write_text(
        """
name: bad string
on: push
permissions: write
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
""",
        encoding="utf-8",
    )
    result = audit([path], Options())
    assert [item.rule_id for item in result.findings] == ["GHA-PERM-009"]


def test_job_cache_mode_overrides_the_workflow(tmp_path: Path) -> None:
    path = tmp_path / "cache.yml"
    path.write_text(
        """
name: cache override
on: pull_request_target
permissions: {}
cache-mode: write
jobs:
  test:
    cache-mode: read
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
""",
        encoding="utf-8",
    )
    assert audit([path], Options()).findings == ()

    inherited = tmp_path / "inherited.yml"
    inherited.write_text(
        """
name: cache inherited
on: workflow_run
permissions: {}
cache-mode: write-only
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
""",
        encoding="utf-8",
    )
    assert _severity(inherited, "GHA-CACHE-001") is Severity.HIGH


def test_matrix_self_hosted_label(tmp_path: Path) -> None:
    path = tmp_path / "matrix.yml"
    path.write_text(
        """
name: matrix
on: pull_request
permissions:
  contents: read
jobs:
  test:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: [self-hosted, ubuntu-latest]
    steps:
      - run: python -m pytest
""",
        encoding="utf-8",
    )
    assert _severity(path, "GHA-RUN-001") is Severity.HIGH


def test_expression_and_command_heuristics() -> None:
    assert untrusted_paths("github.event.pull_request.title") == (
        "github.event.pull_request.title",
    )
    assert untrusted_paths("github.ref_name") == ()
    assert untrusted_paths("github.event.workflow_run.head_sha") == ()
    assert expression_is_boolean("contains(github.event.pull_request.labels.*.name, 'example')")
    assert expression_is_boolean("github.event.pull_request.title == 'example'")
    assert expression_is_boolean("startsWith(github.head_ref, 'example')")
    assert not expression_is_boolean("github.event.pull_request.title")

    push = analyze_run("git push origin HEAD:refs/heads/example-branch")
    assert push.scopes == {"contents": "write"}
    assert push.opaque is False
    assert analyze_run("python -m pytest").opaque is False
    assert analyze_run("python -m pytest").scopes == {}
    assert analyze_run("./release.sh").opaque is True
    assert analyze_run("gh release create example").scopes["contents"] == "write"
    published = analyze_run("npm publish")
    assert "packages" not in published.scopes
    gated = analyze_run("npm publish --registry https://npm.pkg.github.com")
    assert gated.scopes["packages"] == "write"


def test_catalog_conditionals() -> None:
    checkout = lookup_action("actions/checkout", {})
    assert checkout is not None
    assert checkout.scopes == {"contents": "read"}
    token = lookup_action("actions/checkout", {"token": "${{ secrets.EXAMPLE_ONLY }}"})
    assert token is not None
    assert token.scopes == {}
    stale = lookup_action("actions/stale", {})
    assert stale is not None
    assert "contents" not in stale.scopes
    deleting = lookup_action("actions/stale", {"delete-branch": "true"})
    assert deleting is not None
    assert deleting.scopes["contents"] == "write"
    aws = lookup_action("aws-actions/configure-aws-credentials", {})
    assert aws is not None
    assert aws.scopes == {}
    pypi = lookup_action("pypa/gh-action-pypi-publish", {"password": "${{ secrets.EXAMPLE_ONLY }}"})
    assert pypi is not None
    assert pypi.scopes == {}
    codeql = lookup_action("github/codeql-action/analyze", {})
    assert codeql is not None
    assert codeql.scopes["security-events"] == "write"
    assert lookup_action("actions/github-script", {}) is None


def test_permission_expansion_matches_the_syntax_reference() -> None:
    read_all = expand_permissions("read-all", {})
    write_all = expand_permissions("write-all", {})
    assert "id-token" not in read_all
    assert "copilot-requests" not in read_all
    assert read_all["vulnerability-alerts"] == "read"
    assert write_all["id-token"] == "write"
    assert write_all["contents"] == "write"
    assert write_all["vulnerability-alerts"] == "read"
    rendered = format_permissions({"contents": "read", "id-token": "write"})
    assert rendered.splitlines() == ["permissions:", "  contents: read", "  id-token: write"]


def test_on_is_not_parsed_as_a_boolean() -> None:
    result = audit([CLEAN / "pull-request-ci.yml"], Options())
    assert result.documents[0].events == frozenset({"pull_request"})
