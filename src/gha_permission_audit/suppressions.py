"""Inline suppressions.

A suppression is a YAML comment on the finding's line or the line above it:

    # gha-permission-audit: suppress GHA-PIN-001 reason=mirror retags after review

The reason is required, at least 8 characters, and must contain a letter.
A comment that names the tool but does not match that form does not suppress
anything, and it produces GHA-SUP-001. GHA-SUP-001 cannot itself be suppressed.
"""

from __future__ import annotations

import re

from gha_permission_audit.models import Finding

_MARKER = "gha-permission-audit:"
_SUPPRESS = re.compile(
    r"suppress\s+(?P<ids>GHA-[A-Z]+-\d{3}(?:\s*,\s*GHA-[A-Z]+-\d{3})*)"
    r"\s+reason=(?P<reason>.+)$"
)
_MIN_REASON = 8


class Suppression:
    def __init__(self, line: int, rules: frozenset[str], reason: str, error: str | None) -> None:
        self.line = line
        self.rules = rules
        self.reason = reason
        self.error = error

    @property
    def valid(self) -> bool:
        return self.error is None


def parse_suppressions(text: str) -> tuple[Suppression, ...]:
    found: list[Suppression] = []
    for index, line in enumerate(text.splitlines(), start=1):
        marker = line.find("#")
        if marker < 0:
            continue
        comment = line[marker + 1 :]
        start = comment.find(_MARKER)
        if start < 0:
            continue
        body = comment[start + len(_MARKER) :].strip()
        match = _SUPPRESS.fullmatch(body)
        if match is None:
            found.append(
                Suppression(
                    index,
                    frozenset(),
                    "",
                    "expected 'suppress GHA-RULE-000 reason=...' with a reason",
                )
            )
            continue
        reason = match.group("reason").strip()
        if len(reason) < _MIN_REASON or not any(char.isalpha() for char in reason):
            found.append(
                Suppression(
                    index,
                    frozenset(),
                    reason,
                    f"reason must be at least {_MIN_REASON} characters and contain a letter",
                )
            )
            continue
        rules = frozenset(part.strip() for part in match.group("ids").split(","))
        found.append(Suppression(index, rules, reason, None))
    return tuple(found)


def apply_suppressions(
    findings: list[Finding], suppressions: tuple[Suppression, ...]
) -> list[Finding]:
    valid = [item for item in suppressions if item.valid]
    kept: list[Finding] = []
    for finding in findings:
        if finding.rule_id == "GHA-SUP-001":
            kept.append(finding)
            continue
        if _suppressed(finding, valid):
            continue
        kept.append(finding)
    return kept


def _suppressed(finding: Finding, suppressions: list[Suppression]) -> bool:
    for item in suppressions:
        if finding.rule_id not in item.rules:
            continue
        if item.line == finding.line or item.line == finding.line - 1:
            return True
    return False
