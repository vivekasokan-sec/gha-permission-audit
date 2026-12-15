"""Untrusted expression detection for `run:` and `actions/github-script`.

GitHub's script-injection page says attacker-controlled context values
typically end in body, default_branch, email, head_ref, label, message, name,
page_name, ref, or title, and calls out branch names separately. `head_branch`
is included for that reason.

`github.event.repository.*`, organization, enterprise, sender, and installation
metadata are the workflow repository, not the pull request head. Pull request
base refs are branches that already exist on the base repository. Those paths
are not flagged. `github.ref_name` on `push` is a collaborator-controlled
branch name and is a known limit: it is not flagged.

`contains`, `startsWith`, and `endsWith` return booleans. A comparison does
too. Substituting `true` or `false` cannot carry shell metacharacters, so an
expression whose whole result is boolean is not reported.
"""

from __future__ import annotations

import re

_EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_PATH = re.compile(r"github(?:\.(?:\*|[A-Za-z_][A-Za-z0-9_]*))+")
_STRING = re.compile(r"'[^']*'|\"[^\"]*\"")
_CMP = re.compile(r"[^&|=!<>()]+\s*(?:==|!=|<=|>=|<|>)\s*[^&|=!<>()]+")

_SUFFIXES = frozenset(
    {
        "body",
        "default_branch",
        "email",
        "head_branch",
        "head_ref",
        "label",
        "message",
        "name",
        "page_name",
        "ref",
        "title",
    }
)
_REF_OR_NAME_PARENTS = frozenset(
    {
        "comment",
        "commit",
        "commits",
        "discussion",
        "head",
        "issue",
        "issues",
        "pages",
        "review",
        "review_comment",
    }
)
_EXCLUDED_EXACT = frozenset(
    {
        "github.event.workflow.name",
        "github.event.workflow_run.conclusion",
        "github.event.workflow_run.head_sha",
        "github.event.workflow_run.name",
        "github.event.workflow_run.path",
    }
)
_EXCLUDED_SECOND = frozenset({"enterprise", "installation", "organization", "repository", "sender"})


def untrusted_paths(expression: str) -> tuple[str, ...]:
    found: list[str] = []
    for match in _PATH.finditer(expression):
        path = match.group(0)
        if _is_untrusted(path) and path not in found:
            found.append(path)
    return tuple(found)


def _is_untrusted(path: str) -> bool:
    if path == "github.head_ref":
        return True
    if path in _EXCLUDED_EXACT or not path.startswith("github.event."):
        return False
    parts = path.split(".")
    if len(parts) >= 3 and parts[2] in _EXCLUDED_SECOND:
        return False
    if ".base." in path:
        return False
    final = parts[-1]
    if final in {"ref", "name"}:
        return any(part in _REF_OR_NAME_PARENTS for part in parts)
    return final in _SUFFIXES


def expression_is_boolean(expression: str) -> bool:
    """True when the expression result cannot carry attacker-controlled text."""
    stripped = _STRING.sub("''", expression)
    stripped = _replace_bool_functions(stripped)
    for _ in range(6):
        replaced = _CMP.sub(" true ", stripped)
        if replaced == stripped:
            break
        stripped = replaced
    leftovers = re.sub(r"(?i)\b(?:true|false|null)\b|&&|\|\||!|\(|\)|\s+|''", "", stripped)
    return leftovers == ""


def _replace_bool_functions(text: str) -> str:
    names = ("contains", "startsWith", "endsWith")
    pieces: list[str] = []
    index = 0
    while index < len(text):
        matched = False
        for name in names:
            if not text.startswith(name, index):
                continue
            before = text[index - 1] if index else ""
            if before.isalnum() or before == "_":
                continue
            cursor = index + len(name)
            while cursor < len(text) and text[cursor].isspace():
                cursor += 1
            if cursor >= len(text) or text[cursor] != "(":
                continue
            end = _match_paren(text, cursor)
            if end is None:
                continue
            pieces.append(" true ")
            index = end + 1
            matched = True
            break
        if not matched:
            pieces.append(text[index])
            index += 1
    return "".join(pieces)


def _match_paren(text: str, open_index: int) -> int | None:
    depth = 0
    for index in range(open_index, len(text)):
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index
    return None


def injectable_expressions(script: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Return (expression body, untrusted paths) for non-boolean injections."""
    hits: list[tuple[str, tuple[str, ...]]] = []
    for match in _EXPR.finditer(script):
        body = match.group(1).strip()
        if expression_is_boolean(body):
            continue
        paths = untrusted_paths(body)
        if paths:
            hits.append((body, paths))
    return tuple(hits)


def input_expressions(script: str) -> tuple[str, ...]:
    """Direct `${{ inputs.* }}` interpolation that is not a boolean result."""
    hits: list[str] = []
    for match in _EXPR.finditer(script):
        body = match.group(1).strip()
        if "inputs." not in body or expression_is_boolean(body):
            continue
        hits.append(body)
    return tuple(hits)
