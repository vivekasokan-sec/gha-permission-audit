"""Curated action-to-permission map.

Each entry is a scope this tool will defend from a public README or from
GitHub's own docs, reviewed for v0.1.0. An action that is not listed is
unknown. Unknown actions make the job's suggestion partial, and partial
jobs do not produce over-broad write findings. That misses a custom action
that ignores its extra scopes. It avoids flagging a scope a third-party
action actually uses.

`actions/stale` is the one place two official examples disagree. The
workflow syntax reference shows `issues: write` and `pull-requests: write`.
The action README's restricted-token block also lists `actions: write`, and
`contents: write` only when `delete-branch` is set. The suggestion includes
`actions: write` so a workflow that followed the action README is not
flagged. `contents: write` stays conditional.
"""

from __future__ import annotations

from collections.abc import Callable

from gha_permission_audit.commands import RunEffect


def _need(scopes: dict[str, str], *reasons: str) -> RunEffect:
    return RunEffect(scopes, reasons, False)


def _empty(reason: str) -> Callable[[dict[str, str]], RunEffect]:
    def lookup(_with_values: dict[str, str]) -> RunEffect:
        return _need({}, reason)

    return lookup


def _checkout(with_values: dict[str, str]) -> RunEffect:
    # actions/checkout README, "Recommended permissions".
    if with_values.get("token", "").strip() or with_values.get("ssh-key", "").strip():
        return _need(
            {},
            "actions/checkout is using a token or ssh-key input, so no contents "
            "scope is added for the job's GITHUB_TOKEN.",
        )
    return _need(
        {"contents": "read"},
        "actions/checkout reads the repository (contents: read) unless a "
        "different token or ssh-key is supplied.",
    )


def _stale(with_values: dict[str, str]) -> RunEffect:
    scopes = {
        "actions": "write",
        "issues": "write",
        "pull-requests": "write",
    }
    reasons = [
        "actions/stale closes and labels issues and pull requests. Its README "
        "also lists actions: write in the restricted-token example. GitHub's "
        "workflow syntax example omits actions: write.",
    ]
    if with_values.get("delete-branch", "").lower() == "true":
        scopes["contents"] = "write"
        reasons.append(
            "delete-branch: true deletes the pull request branch, which the "
            "action README ties to contents: write."
        )
    return _need(scopes, *reasons)


def _labeler(_with_values: dict[str, str]) -> RunEffect:
    return _need(
        {"contents": "read", "pull-requests": "write"},
        "actions/labeler reads the repository and writes pull request labels. "
        "issues: write is only required when the action must create labels; "
        "pre-creating them avoids that scope.",
    )


def _attest(with_values: dict[str, str]) -> RunEffect:
    # GitHub docs, "Using artifact attestations".
    scopes = {
        "attestations": "write",
        "contents": "read",
        "id-token": "write",
    }
    reasons = [
        "actions/attest (and attest-build-provenance) needs id-token: write, "
        "attestations: write, and contents: read.",
    ]
    if with_values.get("push-to-registry", "").lower() == "true":
        scopes["packages"] = "write"
        reasons.append(
            "push-to-registry: true is the container case, which the same doc "
            "adds packages: write for."
        )
    return _need(scopes, *reasons)


def _deploy_pages(_with_values: dict[str, str]) -> RunEffect:
    return _need(
        {"id-token": "write", "pages": "write"},
        "actions/deploy-pages documents pages: write and id-token: write on the deployment job.",
    )


def _codeql(_with_values: dict[str, str]) -> RunEffect:
    return _need(
        {"contents": "read", "security-events": "write"},
        "github/codeql-action requires security-events: write. Private "
        "repositories also require contents: read, so the suggestion always "
        "includes it.",
    )


def _aws(with_values: dict[str, str]) -> RunEffect:
    if with_values.get("role-to-assume", "").strip():
        return _need(
            {"id-token": "write"},
            "aws-actions/configure-aws-credentials with role-to-assume exchanges "
            "a GitHub OIDC token, which needs id-token: write.",
        )
    return _need(
        {},
        "aws-actions/configure-aws-credentials without role-to-assume is not "
        "treated as an OIDC consumer.",
    )


def _scorecard(_with_values: dict[str, str]) -> RunEffect:
    # ossf/scorecard-action README at v2.6.0 (commit 23f22cd).
    return _need(
        {
            "checks": "read",
            "contents": "read",
            "id-token": "write",
            "issues": "read",
            "pull-requests": "read",
            "security-events": "write",
        },
        "ossf/scorecard-action v2.6.0 README requires security-events: write and "
        "id-token: write to publish results, and lists contents, issues, "
        "pull-requests, and checks as read.",
    )


def _pypi(with_values: dict[str, str]) -> RunEffect:
    if with_values.get("password", "").strip() or with_values.get("user", "").strip():
        return _need(
            {},
            "pypa/gh-action-pypi-publish is using a username or password, so "
            "trusted publishing's id-token: write is not added.",
        )
    return _need(
        {"id-token": "write"},
        "pypa/gh-action-pypi-publish trusted publishing needs id-token: write "
        "when no username or password is set.",
    )


_EMPTY_REASON = (
    "This action's reviewed examples do not require an extra GITHUB_TOKEN scope. "
    "Cache access is controlled by cache-mode, not by the actions scope."
)

_EXACT: dict[str, Callable[[dict[str, str]], RunEffect]] = {
    "actions/attest": _attest,
    "actions/attest-build-provenance": _attest,
    "actions/cache": _empty(_EMPTY_REASON),
    "actions/cache/restore": _empty(_EMPTY_REASON),
    "actions/cache/save": _empty(_EMPTY_REASON),
    "actions/checkout": _checkout,
    "actions/deploy-pages": _deploy_pages,
    "actions/download-artifact": _empty(
        "actions/download-artifact v4 README examples download artifacts from "
        "the same run without a GITHUB_TOKEN permissions block. A github-token "
        "aimed at another repository is documented to need actions: read on "
        "that token; this catalog does not add it."
    ),
    "actions/labeler": _labeler,
    "actions/setup-dotnet": _empty(_EMPTY_REASON),
    "actions/setup-go": _empty(_EMPTY_REASON),
    "actions/setup-java": _empty(_EMPTY_REASON),
    "actions/setup-node": _empty(_EMPTY_REASON),
    "actions/setup-python": _empty(_EMPTY_REASON),
    "actions/setup-ruby": _empty(_EMPTY_REASON),
    "actions/stale": _stale,
    "actions/upload-artifact": _empty(
        "actions/upload-artifact v4 README examples do not set a GITHUB_TOKEN "
        "permissions scope for an upload in the same workflow run."
    ),
    "aws-actions/configure-aws-credentials": _aws,
    "ossf/scorecard-action": _scorecard,
    "pypa/gh-action-pypi-publish": _pypi,
}


def lookup_action(action_id: str, with_values: dict[str, str]) -> RunEffect | None:
    key = action_id.lower()
    if key in _EXACT:
        return _EXACT[key](with_values)
    if key.startswith("github/codeql-action/"):
        return _codeql(with_values)
    if key.startswith("actions/upload-artifact/") or key.startswith("actions/download-artifact/"):
        return _EXACT[key.split("/", 2)[0] + "/" + key.split("/", 2)[1]](with_values)
    return None
