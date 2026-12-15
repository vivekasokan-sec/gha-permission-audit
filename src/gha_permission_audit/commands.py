"""Infer GITHUB_TOKEN use from `run:` text.

These are heuristics over the script text. They are not GitHub syntax.
A script is "understood" when every command is on a short allowlist of
build, test, and `git`/`gh` commands. `pytest`, `npm test`, and `make` run
repository files and can hide a `git push`. Treating them as opaque would
also hide the common case this tool is for: a test job granted `contents:
write`. The known miss is documented. `curl`, `gh api`, `./script`, and
`bash script.sh` stay opaque, and an opaque script suppresses over-broad
write findings for that job. `cyclonedx-py` is on the list because it reads
the local environment and does not use `GITHUB_TOKEN`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from gha_permission_audit.scopes import merge_scopes

_WORD = re.compile(r"""'[^']*'|"[^"]*"|[^\s]+""")
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

_BENIGN = frozenset(
    {
        ":",
        "cargo",
        "cat",
        "cd",
        "cp",
        "cyclonedx-py",
        "docker",
        "echo",
        "export",
        "false",
        "gh",
        "git",
        "go",
        "ls",
        "make",
        "mkdir",
        "mv",
        "mypy",
        "npm",
        "pnpm",
        "printf",
        "pwd",
        "pytest",
        "python",
        "python3",
        "rm",
        "ruff",
        "set",
        "test",
        "true",
        "twine",
        "yarn",
    }
)
_PR_WRITE = frozenset({"close", "comment", "create", "edit", "merge", "ready", "reopen", "review"})
_ISSUE_WRITE = frozenset({"close", "comment", "create", "edit", "reopen"})
_PR_READ = frozenset({"checkout", "checks", "diff", "list", "status", "view"})


@dataclass(frozen=True)
class RunEffect:
    scopes: dict[str, str]
    reasons: tuple[str, ...]
    opaque: bool


def analyze_run(script: str) -> RunEffect:
    scopes: dict[str, str] = {}
    reasons: list[str] = []
    opaque = False
    for segment in _segments(script):
        effect = _segment(segment)
        scopes = merge_scopes(scopes, effect.scopes)
        reasons.extend(effect.reasons)
        opaque = opaque or effect.opaque
    return RunEffect(scopes, tuple(reasons), opaque)


def _segments(script: str) -> list[str]:
    text = script.replace("\\\n", " ")
    parts = re.split(r"&&|\|\||;|\n|\|", text)
    return [part.strip() for part in parts if part.strip() and not part.strip().startswith("#")]


def _words(segment: str) -> list[str]:
    tokens: list[str] = []
    for match in _WORD.finditer(segment):
        token = match.group(0)
        if len(token) >= 2 and token[0] == token[-1] and token[0] in {"'", '"'}:
            token = token[1:-1]
        tokens.append(token)
    while tokens and _ASSIGN.match(tokens[0]):
        tokens = tokens[1:]
    return tokens


def _segment(segment: str) -> RunEffect:
    tokens = _words(segment)
    if not tokens:
        return RunEffect({}, (), False)
    command = tokens[0]
    if command not in _BENIGN and command not in {"pip", "pip3", "node"}:
        return RunEffect({}, (), True)
    if command in {"pip", "pip3", "node"}:
        return _language(command, tokens)
    if command in {"python", "python3"}:
        return _python(tokens)
    if command == "git":
        return _git(tokens)
    if command == "gh":
        return _gh(tokens)
    if command == "docker":
        return _docker(tokens, segment)
    if command == "npm" and "publish" in tokens[1:]:
        return _npm_publish(segment)
    if command in {"pnpm", "yarn"} and "publish" in tokens[1:]:
        return _npm_publish(segment)
    return RunEffect({}, (), False)


def _language(command: str, tokens: list[str]) -> RunEffect:
    if command == "node" and len(tokens) > 1 and not tokens[1].startswith("-"):
        return RunEffect({}, (), True)
    if command in {"pip", "pip3"}:
        return RunEffect({}, (), False)
    return RunEffect({}, (), False)


def _python(tokens: list[str]) -> RunEffect:
    if len(tokens) > 1 and not tokens[1].startswith("-"):
        return RunEffect({}, (), True)
    return RunEffect({}, (), False)


def _git(tokens: list[str]) -> RunEffect:
    if "push" in tokens[1:]:
        return RunEffect(
            {"contents": "write"},
            ("git push writes commits or tags, which needs contents: write.",),
            False,
        )
    return RunEffect({}, (), False)


def _gh(tokens: list[str]) -> RunEffect:
    if len(tokens) < 2 or tokens[1] == "api":
        return RunEffect({}, (), True)
    sub = tokens[1]
    verb = tokens[2] if len(tokens) > 2 else ""
    if sub == "release":
        return RunEffect(
            {"contents": "write"},
            ("gh release creates or updates a release, which needs contents: write.",),
            False,
        )
    if sub == "pr" and verb in _PR_WRITE:
        return RunEffect(
            {"pull-requests": "write"},
            (f"gh pr {verb} writes pull request data.",),
            False,
        )
    if sub == "pr" and verb in _PR_READ:
        return RunEffect({}, (), False)
    if sub == "issue" and verb in _ISSUE_WRITE:
        return RunEffect(
            {"issues": "write"},
            (f"gh issue {verb} writes issue data.",),
            False,
        )
    if sub == "issue" and verb in {"list", "view", "status"}:
        return RunEffect({}, (), False)
    if sub == "label":
        return RunEffect(
            {"issues": "write"},
            ("gh label writes issue labels.",),
            False,
        )
    if sub in {"auth", "version", "help"}:
        return RunEffect({}, (), False)
    return RunEffect({}, (), True)


def _docker(tokens: list[str], segment: str) -> RunEffect:
    if len(tokens) < 2:
        return RunEffect({}, (), True)
    if tokens[1] == "push" or "push" in tokens[1:]:
        if "ghcr.io" in segment:
            return RunEffect(
                {"packages": "write"},
                ("docker push to ghcr.io publishes a package, which needs packages: write.",),
                False,
            )
        return RunEffect({}, (), False)
    if tokens[1] in {"build", "buildx", "images", "info", "login", "tag", "version"}:
        return RunEffect({}, (), False)
    return RunEffect({}, (), True)


def _npm_publish(segment: str) -> RunEffect:
    if "npm.pkg.github.com" in segment or "NODE_AUTH_TOKEN" in segment:
        return RunEffect(
            {"packages": "write"},
            ("Publishing to GitHub Packages needs packages: write.",),
            False,
        )
    return RunEffect({}, (), False)
