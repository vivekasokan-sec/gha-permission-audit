"""GITHUB_TOKEN scopes from the workflow syntax reference.

Reviewed against
https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax
on 2026-12-15. The syntax example is the order used in suggestions.
`id-token` and `copilot-requests` have no `read` level. `vulnerability-alerts`
has no `write` level. `read-all` and `write-all` include `vulnerability-alerts`
as `read`. This model does not treat `read-all` as granting `id-token` or
`copilot-requests`, because those scopes have no read level.
"""

from __future__ import annotations

SCOPE_ORDER: tuple[str, ...] = (
    "actions",
    "artifact-metadata",
    "attestations",
    "checks",
    "code-quality",
    "contents",
    "copilot-requests",
    "deployments",
    "id-token",
    "issues",
    "discussions",
    "packages",
    "pages",
    "pull-requests",
    "security-events",
    "statuses",
    "vulnerability-alerts",
)

READ_WRITE_SCOPES: frozenset[str] = frozenset(
    {
        "actions",
        "artifact-metadata",
        "attestations",
        "checks",
        "code-quality",
        "contents",
        "deployments",
        "discussions",
        "issues",
        "packages",
        "pages",
        "pull-requests",
        "security-events",
        "statuses",
    }
)

WRITE_ONLY_SCOPES: frozenset[str] = frozenset({"copilot-requests", "id-token"})
READ_ONLY_SCOPES: frozenset[str] = frozenset({"vulnerability-alerts"})
KNOWN_SCOPES: frozenset[str] = READ_WRITE_SCOPES | WRITE_ONLY_SCOPES | READ_ONLY_SCOPES

# Writes that can publish, deploy, dismiss scanning alerts, or mint an OIDC
# credential. Other writes are still reported, at medium.
HIGH_WRITE_SCOPES: frozenset[str] = frozenset(
    {
        "actions",
        "attestations",
        "copilot-requests",
        "deployments",
        "packages",
        "pages",
        "security-events",
    }
)

_RANK: dict[str, int] = {"none": 0, "read": 1, "write": 2}


def allowed_levels(scope: str) -> frozenset[str]:
    if scope in WRITE_ONLY_SCOPES:
        return frozenset({"write", "none"})
    if scope in READ_ONLY_SCOPES:
        return frozenset({"read", "none"})
    if scope in READ_WRITE_SCOPES:
        return frozenset({"read", "write", "none"})
    return frozenset()


def higher_level(current: str | None, new: str) -> str:
    if current is None or _RANK.get(new, 0) > _RANK.get(current, 0):
        return new
    return current


def merge_scopes(base: dict[str, str], extra: dict[str, str]) -> dict[str, str]:
    merged = dict(base)
    for scope, level in extra.items():
        merged[scope] = higher_level(merged.get(scope), level)
    return merged


def expand_permissions(kind: str, scopes: dict[str, str]) -> dict[str, str]:
    if kind == "empty":
        return {}
    if kind == "read-all":
        expanded = {scope: "read" for scope in READ_WRITE_SCOPES}
        expanded["vulnerability-alerts"] = "read"
        return expanded
    if kind == "write-all":
        expanded = {scope: "write" for scope in READ_WRITE_SCOPES}
        expanded["id-token"] = "write"
        expanded["copilot-requests"] = "write"
        expanded["vulnerability-alerts"] = "read"
        return expanded
    if kind == "map":
        return dict(scopes)
    return {}


def format_permissions(scopes: dict[str, str]) -> str:
    if not scopes:
        return "permissions: {}"
    lines = ["permissions:"]
    for scope in SCOPE_ORDER:
        if scope in scopes:
            lines.append(f"  {scope}: {scopes[scope]}")
    for scope in sorted(scopes):
        if scope not in SCOPE_ORDER:
            lines.append(f"  {scope}: {scopes[scope]}")
    return "\n".join(lines)
