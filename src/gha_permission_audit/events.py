"""Event sets taken from GitHub's security docs, not from guesswork.

`pull_request`, `pull_request_review`, and `pull_request_review_comment` run
the workflow from the pull request merge commit and, for a fork, get a
read-only token and no repository secrets. They are the safe place to run
untrusted code, and they are not in the privileged set.

`pull_request_target` keeps the base workflow, secrets, and a writable token.
`workflow_run` and `issue_comment` are the other events GitHub names in the
same warning: a fork can cause them, and they run with secrets.

Cache writes are different. GitHub's dependency caching reference says
`pull_request` caches stay on the merge ref, and names `pull_request_target`,
`issue_comment`, and `workflow_run` as the low-trust triggers whose default
cache access is read-only.
"""

from __future__ import annotations

PRIVILEGED_UNTRUSTED_EVENTS: frozenset[str] = frozenset(
    {"pull_request_target", "workflow_run", "issue_comment"}
)

# Events that can put code from someone without write access onto the runner.
# `pull_request` and the review events check out the merge commit by default.
# `issue_comment` and `workflow_run` run the base workflow, which is still a
# job an outside user can start on a self-hosted machine.
SELF_HOSTED_UNTRUSTED_EVENTS: frozenset[str] = frozenset(
    {
        "pull_request",
        "pull_request_target",
        "pull_request_review",
        "pull_request_review_comment",
        "issue_comment",
        "workflow_run",
    }
)

CACHE_LOW_TRUST_EVENTS: frozenset[str] = frozenset(
    {"pull_request_target", "issue_comment", "workflow_run"}
)
