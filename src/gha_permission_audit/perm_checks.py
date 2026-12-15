"""Permission rules. Suggestions are computed before these run."""

from __future__ import annotations

from dataclasses import dataclass

from gha_permission_audit.models import (
    Document,
    Finding,
    Job,
    JobSuggestion,
    Permissions,
    Severity,
)
from gha_permission_audit.rules import make_finding
from gha_permission_audit.scopes import (
    HIGH_WRITE_SCOPES,
    KNOWN_SCOPES,
    allowed_levels,
    expand_permissions,
    format_permissions,
)


@dataclass(frozen=True)
class Effective:
    source: str
    permissions: Permissions | None
    scopes: dict[str, str] | None


def permission_findings(
    document: Document, suggestions: tuple[JobSuggestion, ...]
) -> list[Finding]:
    if document.kind != "workflow":
        return _syntax_blocks(document)
    by_job = {item.job_id: item for item in suggestions}
    findings: list[Finding] = []
    findings.extend(_write_all(document, by_job))
    findings.extend(_syntax_blocks(document))
    for job in document.jobs:
        findings.extend(_job_permissions(document, job, by_job.get(job.job_id)))
    return findings


def effective(document: Document, job: Job) -> Effective:
    if job.permissions is not None:
        chosen = job.permissions
        source = "job"
    elif document.permissions is not None:
        chosen = document.permissions
        source = "workflow"
    else:
        return Effective("default", None, None)
    if chosen.kind == "invalid":
        return Effective("invalid", chosen, None)
    return Effective(source, chosen, expand_permissions(chosen.kind, chosen.scopes))


def _job_permissions(
    document: Document, job: Job, suggestion: JobSuggestion | None
) -> list[Finding]:
    grant = effective(document, job)
    rendered = _rendered(suggestion)
    if grant.source == "default":
        return [
            make_finding(
                "GHA-PERM-001",
                document=document,
                message=(
                    f"Job {job.job_id} has no permissions block and does not "
                    "inherit one. It uses the organization or repository default, "
                    "which may be read/write on every scope. An explicit block "
                    "records the decision even when the default is already restricted."
                ),
                line=job.line,
                column=job.column,
                job_id=job.job_id,
                suggestion=rendered,
            )
        ]
    if grant.permissions is None or grant.scopes is None:
        return []
    if grant.permissions.kind == "write-all":
        return []
    if suggestion is None or suggestion.confidence != "complete":
        return []
    findings: list[Finding] = []
    needed = suggestion.permissions
    for scope, level in grant.scopes.items():
        if scope not in KNOWN_SCOPES or level != "write":
            continue
        if needed.get(scope) == "write":
            continue
        findings.append(_unused(document, job, grant, scope, rendered))
    return findings


def _unused(
    document: Document,
    job: Job,
    grant: Effective,
    scope: str,
    rendered: str | None,
) -> Finding:
    permissions = grant.permissions
    assert permissions is not None
    if grant.source == "job":
        line, column = permissions.scope_lines.get(scope, (permissions.line, permissions.column))
        where = f"Job {job.job_id} sets {scope}: write"
    else:
        line, column = job.line, job.column
        where = (
            f"Job {job.job_id} inherits {scope}: write from the workflow "
            f"permissions at line {permissions.line}"
        )
    if scope == "contents":
        rule_id = "GHA-PERM-003"
        detail = "and no recognized step pushes or publishes."
    elif scope == "id-token":
        rule_id = "GHA-PERM-004"
        detail = "and no recognized step consumes an OIDC token."
    else:
        rule_id = "GHA-PERM-005"
        detail = "and no recognized step uses that scope."
    severity = Severity.HIGH if rule_id == "GHA-PERM-005" and scope in HIGH_WRITE_SCOPES else None
    return make_finding(
        rule_id,
        document=document,
        message=f"{where}, {detail}",
        line=line,
        column=column,
        job_id=job.job_id,
        suggestion=rendered,
        severity=severity,
    )


def _write_all(document: Document, by_job: dict[str, JobSuggestion]) -> list[Finding]:
    findings: list[Finding] = []
    if document.permissions is not None and document.permissions.kind == "write-all":
        inherited = [job for job in document.jobs if job.permissions is None]
        findings.append(_write_all_finding(document, document.permissions, None, inherited, by_job))
    for job in document.jobs:
        if job.permissions is not None and job.permissions.kind == "write-all":
            findings.append(_write_all_finding(document, job.permissions, job, [job], by_job))
    return findings


def _write_all_finding(
    document: Document,
    permissions: Permissions,
    job: Job | None,
    covered: list[Job],
    by_job: dict[str, JobSuggestion],
) -> Finding:
    blocks = [
        f"# {item.job_id}\n{format_permissions(by_job[item.job_id].permissions)}"
        for item in covered
        if item.job_id in by_job
    ]
    suggestion = "\n\n".join(blocks) if blocks else None
    if job is None:
        message = (
            "Workflow permissions are write-all. Every job without its own "
            "permissions block inherits write on contents, packages, id-token, "
            "and the other write scopes."
        )
        job_id = None
    else:
        message = (
            f"Job {job.job_id} sets permissions: write-all, which grants every "
            "write scope, including contents, packages, and id-token."
        )
        job_id = job.job_id
    return make_finding(
        "GHA-PERM-002",
        document=document,
        message=message,
        line=permissions.line,
        column=permissions.column,
        job_id=job_id,
        suggestion=suggestion,
    )


def _syntax_blocks(document: Document) -> list[Finding]:
    findings: list[Finding] = []
    if document.permissions is not None:
        findings.extend(_syntax(document, document.permissions, None))
    for job in document.jobs:
        if job.permissions is not None:
            findings.extend(_syntax(document, job.permissions, job.job_id))
    return findings


def _syntax(document: Document, permissions: Permissions, job_id: str | None) -> list[Finding]:
    if permissions.kind == "invalid":
        shown = permissions.raw if permissions.raw is not None else "this value"
        return [
            make_finding(
                "GHA-PERM-009",
                document=document,
                message=(
                    f"permissions: {shown} is not valid. Use read-all, write-all, "
                    "or a map of scopes."
                ),
                line=permissions.line,
                column=permissions.column,
                job_id=job_id,
            )
        ]
    if permissions.kind != "map":
        return []
    findings: list[Finding] = []
    for scope, level in permissions.scopes.items():
        line, column = permissions.scope_lines.get(scope, (permissions.line, permissions.column))
        if scope not in KNOWN_SCOPES:
            message = (
                f"{scope!r} is not a GITHUB_TOKEN scope in the current workflow syntax reference."
            )
        elif level not in allowed_levels(scope):
            allowed = ", ".join(sorted(allowed_levels(scope)))
            message = f"{scope}: {level} is not a valid level. Allowed: {allowed}."
        else:
            continue
        findings.append(
            make_finding(
                "GHA-PERM-009",
                document=document,
                message=message,
                line=line,
                column=column,
                job_id=job_id,
            )
        )
    return findings


def _rendered(suggestion: JobSuggestion | None) -> str | None:
    if suggestion is None:
        return None
    return format_permissions(suggestion.permissions)
