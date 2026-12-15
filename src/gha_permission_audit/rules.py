"""Rule catalog. Framework IDs were checked against public pages on 2026-12-15.

CWE names come from cwe.mitre.org view pages. CWE-269 is not used: its page
marks mapping to it as discouraged. ATT&CK IDs come from attack.mitre.org.
OWASP IDs come from the CI/CD Security Risks Top 10.
"""

from __future__ import annotations

from dataclasses import dataclass

from gha_permission_audit.models import Document, Finding, Severity


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    default_severity: Severity
    rationale: str
    fix: str
    docs: tuple[str, ...]
    cwe: tuple[str, ...]
    owasp: tuple[str, ...]
    attack: tuple[str, ...]


_PERM_DOCS = (
    "https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#defining-access-for-the-github_token-scopes",
    "https://docs.github.com/en/actions/reference/security/secure-use#modifying-the-permissions-for-the-github_token",
)
_PIN_DOCS = (
    "https://docs.github.com/en/actions/reference/security/secure-use#using-third-party-actions",
    "https://docs.github.com/en/actions/reference/security/secure-use#creating-a-workflow-dependency-lockfile",
)
_PPE_DOCS = (
    "https://docs.github.com/en/actions/reference/security/secure-use#preventing-pwn-requests",
    "https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target",
)
_INJ_DOCS = (
    "https://docs.github.com/en/actions/reference/security/secure-use#understanding-the-risk-of-script-injections",
    "https://docs.github.com/en/actions/tutorials/secure-your-github-actions-usage/security-harden-actions-usage/use-secrets-safely-and-securely-in-your-workflows",
)
_SECRET_DOCS = (
    "https://docs.github.com/en/actions/tutorials/secure-your-github-actions-usage/security-harden-actions-usage/use-secrets-safely-and-securely-in-your-workflows",
)
_RUNNER_DOCS = (
    "https://docs.github.com/en/actions/reference/security/secure-use#hardening-for-self-hosted-runners",
)
_CACHE_DOCS = (
    "https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching#cache-access-restrictions",
)

_CWE_250 = ("CWE-250",)
_CWE_829 = ("CWE-829",)
_CWE_494 = ("CWE-494",)
_CWE_94 = ("CWE-94",)
_CWE_532 = ("CWE-532",)
_CWE_200 = ("CWE-200",)
_SEC2 = ("CICD-SEC-2",)
_SEC4 = ("CICD-SEC-4",)
_SEC6 = ("CICD-SEC-6",)
_SEC9 = ("CICD-SEC-9",)
_T1677 = ("T1677",)
_T1195 = ("T1195.001",)


RULES: dict[str, Rule] = {
    rule.id: rule
    for rule in (
        Rule(
            "GHA-PERM-001",
            "Missing permissions block",
            Severity.HIGH,
            "With no permissions key, the job uses the enterprise, organization, "
            "or repository default. Permissive default is read and write on every "
            "scope. The file cannot see which default applies.",
            "Add an explicit permissions block. Set permissions: {} on the "
            "workflow and grant each job only the scopes its steps use.",
            _PERM_DOCS,
            _CWE_250,
            _SEC2,
            (),
        ),
        Rule(
            "GHA-PERM-002",
            "permissions: write-all",
            Severity.HIGH,
            "write-all grants write on every scope that has a write level, "
            "including contents, packages, and id-token. A job almost never "
            "needs all of them.",
            "Replace write-all with the scopes listed in the suggestion for "
            "each job that inherits this block.",
            _PERM_DOCS,
            _CWE_250,
            _SEC2,
            (),
        ),
        Rule(
            "GHA-PERM-003",
            "contents: write is unused",
            Severity.HIGH,
            "contents: write can push commits, tags, and releases. It is not "
            "required to check out or test the repository.",
            "Drop contents to read, or remove it, unless a step in this job "
            "pushes or publishes a release.",
            _PERM_DOCS,
            _CWE_250,
            _SEC2,
            (),
        ),
        Rule(
            "GHA-PERM-004",
            "id-token: write has no recognized OIDC consumer",
            Severity.HIGH,
            "id-token: write lets a step mint an OIDC token for a cloud role. "
            "A job that does not call a recognized OIDC action does not need it.",
            "Remove id-token unless this job assumes a cloud role or publishes "
            "with trusted publishing.",
            _PERM_DOCS,
            _CWE_250,
            _SEC2,
            (),
        ),
        Rule(
            "GHA-PERM-005",
            "Write scope is unused",
            Severity.MEDIUM,
            "A write scope lets the job token change that GitHub resource. The "
            "recognized steps in this job do not use it.",
            "Remove the unused write scope, or narrow it to read when the job only needs to read.",
            _PERM_DOCS,
            _CWE_250,
            _SEC2,
            (),
        ),
        Rule(
            "GHA-PERM-009",
            "Invalid permissions syntax",
            Severity.LOW,
            "GitHub accepts read-all, write-all, an empty map, or a map of "
            "documented scopes. An unknown scope or a level the scope does not "
            "have is ignored or rejected, and it is not a real grant.",
            "Use a scope and level from the workflow syntax reference.",
            _PERM_DOCS,
            _CWE_250,
            _SEC2,
            (),
        ),
        Rule(
            "GHA-PIN-001",
            "Action or image is not pinned to a full commit",
            Severity.HIGH,
            "A tag or branch can be moved to a different commit, including by "
            "someone who compromises the action repository. GitHub's guidance "
            "is a full 40-character commit SHA, or a sha256 digest for a "
            "container. A workflow dependency lockfile covers step actions in "
            "workflows it lists, and does not cover reusable workflows.",
            "Pin the ref to a full commit SHA, pin the image to a sha256 "
            "digest, or onboard the workflow to .github/workflows/actions.lock.",
            _PIN_DOCS,
            _CWE_494 + _CWE_829,
            _SEC9,
            _T1195,
        ),
        Rule(
            "GHA-CHK-001",
            "Privileged workflow checks out and runs untrusted code",
            Severity.CRITICAL,
            "pull_request_target, workflow_run, and issue_comment run with "
            "repository secrets and a token that can write. Checking out the "
            "pull request head, merge ref, or workflow_run head, and then "
            "running a build or test, executes the contributor's code in that "
            "privileged job.",
            "Run untrusted code in pull_request, which gets a read-only token "
            "and no secrets. If a privileged workflow must read the head, do "
            "not execute it. A same-repository guard narrows the finding; it "
            "does not make the pattern safe.",
            _PPE_DOCS,
            _CWE_829,
            _SEC4,
            _T1677,
        ),
        Rule(
            "GHA-CHK-002",
            "Privileged workflow checks out untrusted code",
            Severity.MEDIUM,
            "The checkout is the pull request head or another untrusted ref, "
            "but this file has no later step that runs workspace code. A later "
            "edit that adds a build step turns this into code execution.",
            "Check out the base ref, or move the untrusted build to a pull_request workflow.",
            _PPE_DOCS,
            _CWE_829,
            _SEC4,
            _T1677,
        ),
        Rule(
            "GHA-CHK-003",
            "allow-unsafe-pr-checkout is enabled",
            Severity.HIGH,
            "actions/checkout refuses a pull_request_target job that checks out "
            "the pull request ref unless allow-unsafe-pr-checkout is true. "
            "Setting the flag turns that refusal off.",
            "Remove allow-unsafe-pr-checkout and keep the checkout on the base ref.",
            _PPE_DOCS,
            _CWE_829,
            _SEC4,
            _T1677,
        ),
        Rule(
            "GHA-CHK-004",
            "workflow_run downloads an artifact from the triggering run",
            Severity.MEDIUM,
            "workflow_run can read artifacts uploaded by the workflow that "
            "triggered it. That artifact was produced by the untrusted "
            "workflow, and it is not safe to treat as trusted build input.",
            "Do not download or execute artifacts from the triggering run. "
            "Pass data through a reviewed path, or rebuild from the base ref.",
            _PPE_DOCS,
            _CWE_829,
            _SEC4,
            _T1677,
        ),
        Rule(
            "GHA-INJ-001",
            "Untrusted context is interpolated into a script",
            Severity.HIGH,
            "GitHub substitutes ${{ }} before the shell or the github-script "
            "interpreter runs. A pull request title, body, branch name, commit "
            "message, or similar value can close the string and run as code.",
            "Assign the expression to an environment variable and read that "
            "variable from the script. Do not place the expression inside run.",
            _INJ_DOCS,
            _CWE_94,
            _SEC4,
            _T1677,
        ),
        Rule(
            "GHA-INJ-002",
            "Composite action interpolates inputs into run",
            Severity.MEDIUM,
            "A composite action's inputs are chosen by the caller. Interpolating "
            "${{ inputs.* }} into run has the same substitution problem as an "
            "untrusted workflow context when the caller passes event data.",
            "Pass inputs through the step env map and read the shell variable.",
            _INJ_DOCS,
            _CWE_94,
            _SEC4,
            (),
        ),
        Rule(
            "GHA-SEC-001",
            "Secret is interpolated into a script",
            Severity.MEDIUM,
            "Putting a secret or github.token inside run inlines the value "
            "before the shell runs. Redaction is not reliable once the value "
            "is transformed, and a privileged event makes the same script "
            "reachable from a fork.",
            "Pass the secret in env and reference the environment variable. Do not echo it.",
            _SECRET_DOCS,
            _CWE_532,
            _SEC6,
            (),
        ),
        Rule(
            "GHA-SEC-002",
            "toJSON(secrets) is printed",
            Severity.CRITICAL,
            "toJSON(secrets) serializes the secrets context. Structured data is "
            "one of the cases where GitHub's log redaction does not hold, so "
            "the values can land in the log.",
            "Delete the toJSON(secrets) expression. Print individual non-secret "
            "values if a debug line is required.",
            _SECRET_DOCS,
            _CWE_532,
            _SEC6,
            (),
        ),
        Rule(
            "GHA-SEC-003",
            "Secret is in scope while untrusted code is checked out",
            Severity.CRITICAL,
            "A pull_request_target, workflow_run, or issue_comment job that "
            "checks out the contributor's ref still receives repository "
            "secrets. Any command that job runs can read them.",
            "Do not combine a secret with an untrusted checkout. Split the "
            "untrusted build into pull_request, which does not receive secrets.",
            _SECRET_DOCS + _PPE_DOCS,
            _CWE_200,
            _SEC6 + _SEC4,
            _T1677,
        ),
        Rule(
            "GHA-SEC-004",
            "secrets: inherit passes every secret",
            Severity.MEDIUM,
            "secrets: inherit forwards all repository and organization secrets "
            "to the called workflow or action. The callee's file is not in this "
            "scan, so this tool cannot see which names it uses.",
            "Pass an explicit map of the secret names the callee needs.",
            _SECRET_DOCS,
            _CWE_200,
            _SEC6,
            (),
        ),
        Rule(
            "GHA-RUN-001",
            "Self-hosted runner on an untrusted trigger",
            Severity.HIGH,
            "A self-hosted runner keeps its filesystem, credentials, and network "
            "position between jobs. pull_request runs untrusted code on it. "
            "pull_request_target, issue_comment, and workflow_run can also be "
            "started by someone without write access.",
            "Use a GitHub-hosted runner for those events. Keep self-hosted "
            "runners for triggers that require write access, such as push to a "
            "protected branch.",
            _RUNNER_DOCS,
            _CWE_829,
            _SEC4,
            _T1677,
        ),
        Rule(
            "GHA-CACHE-001",
            "Low-trust trigger can write the default-branch cache",
            Severity.HIGH,
            "GitHub defaults cache-mode to read for pull_request_target, "
            "issue_comment, and workflow_run. Setting write or write-only puts "
            "those jobs back onto the default-branch cache, which a later "
            "privileged job may restore.",
            "Remove cache-mode, or set it to read or none, on those events.",
            _CACHE_DOCS,
            _CWE_829,
            _SEC4,
            _T1677,
        ),
        Rule(
            "GHA-SUP-001",
            "Malformed suppression comment",
            Severity.LOW,
            "A suppression comment has to name one or more rule IDs and a "
            "reason of at least 8 characters. Anything else is ignored and the "
            "underlying finding still reports.",
            "Use: # gha-permission-audit: suppress GHA-PIN-001 reason=why this is accepted",
            (),
            (),
            (),
            (),
        ),
        Rule(
            "GHA-PARSE-001",
            "Workflow file is not valid YAML",
            Severity.HIGH,
            "A file that does not parse cannot be checked. GitHub will also "
            "fail the workflow, but a parse error can hide a rule this tool "
            "would have reported.",
            "Fix the YAML. `on` is a string key; quote it only if a YAML 1.1 "
            "parser is involved. This tool parses YAML 1.2.",
            ("https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax",),
            (),
            (),
            (),
        ),
    )
}


def make_finding(
    rule_id: str,
    *,
    document: Document,
    message: str,
    line: int,
    column: int,
    job_id: str | None = None,
    suggestion: str | None = None,
    severity: Severity | None = None,
) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=severity or rule.default_severity,
        message=message,
        path=document.display_path,
        line=max(line, 1),
        column=max(column, 1),
        fix=rule.fix,
        rationale=rule.rationale,
        job_id=job_id,
        suggestion=suggestion,
        docs=rule.docs,
        cwe=rule.cwe,
        owasp=rule.owasp,
        attack=rule.attack,
    )
