"""Checkout, injection, secret, runner, cache, and pin rules."""

from __future__ import annotations

import re

from gha_permission_audit.events import (
    CACHE_LOW_TRUST_EVENTS,
    PRIVILEGED_UNTRUSTED_EVENTS,
    SELF_HOSTED_UNTRUSTED_EVENTS,
)
from gha_permission_audit.expressions import injectable_expressions, input_expressions
from gha_permission_audit.models import Document, Finding, Job, Options, Severity, Step
from gha_permission_audit.rules import make_finding
from gha_permission_audit.suppressions import Suppression, parse_suppressions
from gha_permission_audit.uses import is_pinned, parse_uses

_FETCH_MARKERS = (
    "github.event.pull_request.head",
    "github.head_ref",
    "github.event.workflow_run.head_sha",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_repository",
    "refs/pull/",
)
_SECRET = re.compile(r"secrets\s*\.")
_TOKEN = re.compile(r"github\.token")
_TOJSON = re.compile(r"toJSON\s*\(\s*secrets\b", re.IGNORECASE)
_EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_GH_PR_CHECKOUT = re.compile(r"\bgh\s+pr\s+checkout\b")
_GH_RUN_DOWNLOAD = re.compile(r"\bgh\s+run\s+download\b")
_SHORT_SHA = re.compile(r"[0-9a-fA-F]{4,39}")


def risk_findings(document: Document, options: Options) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(_pins(document))
    findings.extend(_checkout(document))
    findings.extend(_injection(document))
    findings.extend(_secrets(document))
    findings.extend(_runners(document, options))
    findings.extend(_cache(document))
    findings.extend(_suppression_errors(document))
    return findings


def document_suppressions(document: Document) -> tuple[Suppression, ...]:
    return parse_suppressions(document.text)


def _pins(document: Document) -> list[Finding]:
    findings: list[Finding] = []
    for job in document.jobs:
        if job.uses:
            findings.extend(_pin(document, job.uses, job.uses_line, job.job_id, reusable=True))
        for step in job.steps:
            if step.uses:
                findings.extend(
                    _pin(document, step.uses, step.uses_line, job.job_id, reusable=False)
                )
    if document.action_image and document.action_image.startswith("docker://"):
        findings.extend(
            _pin(
                document,
                document.action_image,
                document.action_image_line,
                None,
                reusable=False,
            )
        )
    return findings


def _pin(
    document: Document,
    raw: str,
    location: tuple[int, int],
    job_id: str | None,
    *,
    reusable: bool,
) -> list[Finding]:
    parsed = parse_uses(raw)
    if parsed.kind in {"local", "invalid"}:
        return []
    if parsed.kind == "action" and document.lockfile_onboarded and not reusable:
        return []
    if is_pinned(parsed):
        return []
    if parsed.kind == "docker":
        message = f"{raw} is not pinned to a sha256 digest of 64 hex characters. A tag can move."
    elif parsed.ref is None:
        message = f"{raw} has no ref. Pin it to a full 40-character commit SHA."
    elif _SHORT_SHA.fullmatch(parsed.ref):
        message = f"{raw} uses an abbreviated commit SHA. Pin the full 40-character SHA."
    else:
        message = (
            f"{raw} is pinned to a branch or tag. Tags and branches can move. "
            "Pin a full 40-character commit SHA."
        )
    if parsed.kind == "reusable":
        message += " A workflow dependency lockfile does not cover reusable workflows."
    elif parsed.kind == "action" and not document.lockfile_onboarded:
        message += (
            " Onboarding this workflow to .github/workflows/actions.lock is the "
            "alternative GitHub documents for step actions."
        )
    return [
        make_finding(
            "GHA-PIN-001",
            document=document,
            message=message,
            line=location[0],
            column=location[1],
            job_id=job_id,
        )
    ]


def _checkout(document: Document) -> list[Finding]:
    if not document.events & PRIVILEGED_UNTRUSTED_EVENTS:
        return []
    findings: list[Finding] = []
    for job in document.jobs:
        mode, step = _untrusted_mode(job)
        if step is not None and mode == "executed":
            guarded = _same_repo_guard(job)
            findings.append(
                make_finding(
                    "GHA-CHK-001",
                    document=document,
                    message=_checkout_message(document, job, step, executed=True, guarded=guarded),
                    line=step.line,
                    column=step.column,
                    job_id=job.job_id,
                    severity=Severity.HIGH if guarded else Severity.CRITICAL,
                )
            )
        elif step is not None and mode == "alone":
            findings.append(
                make_finding(
                    "GHA-CHK-002",
                    document=document,
                    message=_checkout_message(document, job, step, executed=False, guarded=False),
                    line=step.line,
                    column=step.column,
                    job_id=job.job_id,
                )
            )
        unsafe = _unsafe_checkout(job)
        if unsafe is not None and "pull_request_target" in document.events:
            line, column = unsafe.with_lines.get("allow-unsafe-pr-checkout", (unsafe.line, 1))
            findings.append(
                make_finding(
                    "GHA-CHK-003",
                    document=document,
                    message=(
                        "allow-unsafe-pr-checkout: true disables the checkout "
                        "action's refusal to fetch a pull request ref from "
                        "pull_request_target."
                    ),
                    line=line,
                    column=column,
                    job_id=job.job_id,
                )
            )
        if "workflow_run" in document.events:
            download = _artifact_download(job)
            if download is not None:
                findings.append(
                    make_finding(
                        "GHA-CHK-004",
                        document=document,
                        message=(
                            "workflow_run is downloading an artifact. Artifacts "
                            "from the triggering run were produced by that "
                            "workflow, which may have run untrusted code."
                        ),
                        line=download.line,
                        column=download.column,
                        job_id=job.job_id,
                    )
                )
    return findings


def _checkout_message(
    document: Document, job: Job, step: Step, *, executed: bool, guarded: bool
) -> str:
    events = ", ".join(sorted(document.events & PRIVILEGED_UNTRUSTED_EVENTS))
    action = "checks out and runs" if executed else "checks out"
    guard = " A same-repository guard is present, so this is not the fork case." if guarded else ""
    return (
        f"Job {job.job_id} is triggered by {events}, which keeps secrets and a "
        f"writable token, and {action} untrusted code.{guard}"
    )


def _untrusted_mode(job: Job) -> tuple[str, Step | None]:
    alone: Step | None = None
    for index, step in enumerate(job.steps):
        if not _fetches(step):
            continue
        later = any(_executes(item) for item in job.steps[index + 1 :])
        itself = bool(step.run and step.run.strip())
        if later or itself:
            return "executed", step
        alone = step
    if alone is not None:
        return "alone", alone
    return "none", None


def _fetches(step: Step) -> bool:
    checkout_inputs = "\n".join(
        (step.with_values.get("ref", ""), step.with_values.get("repository", ""))
    )
    if any(marker in checkout_inputs for marker in _FETCH_MARKERS):
        return True
    if not step.run:
        return False
    if _GH_PR_CHECKOUT.search(step.run):
        return True
    # A branch name used in a comparison is not a checkout. Require a git
    # command that actually moves HEAD or downloads objects.
    if not re.search(r"\bgit\s+(checkout|fetch|pull|switch)\b", step.run):
        return False
    return any(marker in step.run for marker in _FETCH_MARKERS)


def _executes(step: Step) -> bool:
    if step.run and step.run.strip():
        return True
    if not step.uses:
        return False
    parsed = parse_uses(step.uses)
    if parsed.kind == "docker":
        return True
    return parsed.kind == "action" and parsed.action_id != "actions/checkout"


def _same_repo_guard(job: Job) -> bool:
    text = "\n".join((job.if_expr or "", *(step.if_expr or "" for step in job.steps)))
    if "head.repo.full_name" in text and "github.repository" in text:
        return True
    return "head.repo.fork" in text and "false" in text.lower()


def _unsafe_checkout(job: Job) -> Step | None:
    for step in job.steps:
        if step.with_values.get("allow-unsafe-pr-checkout", "").lower() == "true":
            return step
    return None


def _artifact_download(job: Job) -> Step | None:
    for step in job.steps:
        if step.uses:
            parsed = parse_uses(step.uses)
            if parsed.action_id and parsed.action_id.startswith("actions/download-artifact"):
                return step
        if step.run and _GH_RUN_DOWNLOAD.search(step.run):
            return step
    return None


def _injection(document: Document) -> list[Finding]:
    findings: list[Finding] = []
    for job in document.jobs:
        for step in job.steps:
            if step.run:
                findings.extend(_script_injection(document, job, step.run, step.run_line))
                if document.kind == "action":
                    findings.extend(_input_injection(document, job, step))
            script = step.with_values.get("script", "")
            if script and _is_github_script(step):
                location = step.with_lines.get("script", (step.line, step.column))
                findings.extend(_script_injection(document, job, script, location))
    return findings


def _script_injection(
    document: Document, job: Job, script: str, location: tuple[int, int]
) -> list[Finding]:
    findings: list[Finding] = []
    for _body, paths in injectable_expressions(script):
        shown = ", ".join(paths)
        line, column = _locate(document.text, paths[0], location)
        findings.append(
            make_finding(
                "GHA-INJ-001",
                document=document,
                message=(
                    f"Untrusted context {shown} is interpolated into a script. "
                    "GitHub substitutes the expression before the script runs."
                ),
                line=line,
                column=column,
                job_id=job.job_id,
            )
        )
    return findings


def _input_injection(document: Document, job: Job, step: Step) -> list[Finding]:
    if not step.run:
        return []
    findings: list[Finding] = []
    for body in input_expressions(step.run):
        line, column = _locate(document.text, body, step.run_line)
        findings.append(
            make_finding(
                "GHA-INJ-002",
                document=document,
                message=(
                    "Composite run step interpolates ${{"
                    + body
                    + "}}. Pass the input through env instead."
                ),
                line=line,
                column=column,
                job_id=job.job_id,
            )
        )
    return findings


def _is_github_script(step: Step) -> bool:
    if not step.uses:
        return False
    parsed = parse_uses(step.uses)
    return parsed.action_id == "actions/github-script"


def _secrets(document: Document) -> list[Finding]:
    findings: list[Finding] = []
    privileged = bool(document.events & PRIVILEGED_UNTRUSTED_EVENTS)
    for job in document.jobs:
        if job.secrets_inherit:
            findings.append(
                make_finding(
                    "GHA-SEC-004",
                    document=document,
                    message=(
                        f"Job {job.job_id} sets secrets: inherit, which forwards "
                        "every secret in scope to the called workflow."
                    ),
                    line=job.secrets_line[0],
                    column=job.secrets_line[1],
                    job_id=job.job_id,
                    severity=Severity.HIGH if privileged else Severity.MEDIUM,
                )
            )
        mode, step = _untrusted_mode(job)
        if privileged and mode == "executed" and step is not None and _mentions_secret(job):
            findings.append(
                make_finding(
                    "GHA-SEC-003",
                    document=document,
                    message=(
                        f"Job {job.job_id} references a secret and also checks out "
                        "untrusted code on a trigger that exposes repository secrets."
                    ),
                    line=step.line,
                    column=step.column,
                    job_id=job.job_id,
                )
            )
        for item in job.steps:
            if not item.run:
                continue
            findings.extend(_secret_in_script(document, job, item, privileged))
    return findings


def _secret_in_script(document: Document, job: Job, step: Step, privileged: bool) -> list[Finding]:
    if not step.run:
        return []
    findings: list[Finding] = []
    saw_tojson = False
    for match in _EXPR.finditer(step.run):
        body = match.group(1)
        if _TOJSON.search(body):
            saw_tojson = True
            continue
        if not (_SECRET.search(body) or _TOKEN.search(body)):
            continue
        line, column = _locate(document.text, body.strip(), step.run_line)
        findings.append(
            make_finding(
                "GHA-SEC-001",
                document=document,
                message=(
                    "A secret or github.token is interpolated into run. Pass it "
                    "through env so the shell receives a variable, not a substituted value."
                ),
                line=line,
                column=column,
                job_id=job.job_id,
                severity=Severity.HIGH if privileged else Severity.MEDIUM,
            )
        )
    if saw_tojson:
        line, column = _locate(document.text, "toJSON", step.run_line)
        findings.append(
            make_finding(
                "GHA-SEC-002",
                document=document,
                message=(
                    "toJSON(secrets) serializes the secrets context into the "
                    "script. Log redaction does not cover that structured value."
                ),
                line=line,
                column=column,
                job_id=job.job_id,
            )
        )
    return findings


def _mentions_secret(job: Job) -> bool:
    blobs = list(job.env.values())
    for step in job.steps:
        blobs.extend(step.env.values())
        blobs.extend(step.with_values.values())
        if step.run:
            blobs.append(step.run)
    text = "\n".join(blobs)
    return bool(_SECRET.search(text) or _TOKEN.search(text))


def _runners(document: Document, options: Options) -> list[Finding]:
    if not document.events & SELF_HOSTED_UNTRUSTED_EVENTS:
        return []
    findings: list[Finding] = []
    events = ", ".join(sorted(document.events & SELF_HOSTED_UNTRUSTED_EVENTS))
    severity = Severity.MEDIUM if options.repo_visibility == "private" else Severity.HIGH
    for job in document.jobs:
        if not _self_hosted(job):
            continue
        findings.append(
            make_finding(
                "GHA-RUN-001",
                document=document,
                message=(
                    f"Job {job.job_id} runs on a self-hosted runner and can be "
                    f"started by {events}. A public repository lets an outside "
                    "pull request execute on that machine."
                    if options.repo_visibility != "private"
                    else (
                        f"Job {job.job_id} runs on a self-hosted runner and can be "
                        f"started by {events}. This repository is marked private, "
                        "so the finding is lowered; a reader who can open a pull "
                        "request can still reach the runner."
                    )
                ),
                line=job.runs_on_line[0],
                column=job.runs_on_line[1],
                job_id=job.job_id,
                severity=severity,
            )
        )
    return findings


def _self_hosted(job: Job) -> bool:
    if any(label == "self-hosted" for label in job.runs_on):
        return True
    matrix_hit = any(label == "self-hosted" for label in job.matrix_values)
    return matrix_hit and any("matrix" in label for label in job.runs_on)


def _cache(document: Document) -> list[Finding]:
    if not document.events & CACHE_LOW_TRUST_EVENTS:
        return []
    events = ", ".join(sorted(document.events & CACHE_LOW_TRUST_EVENTS))
    findings: list[Finding] = []
    for job in document.jobs:
        mode, location = _cache_mode(document, job)
        if mode not in {"write", "write-only"}:
            continue
        findings.append(
            make_finding(
                "GHA-CACHE-001",
                document=document,
                message=(
                    f"cache-mode: {mode} on {events} can write the default-branch "
                    "cache. Those events default to read for that reason."
                ),
                line=location[0],
                column=location[1],
                job_id=job.job_id,
            )
        )
    return findings


def _cache_mode(document: Document, job: Job) -> tuple[str | None, tuple[int, int]]:
    if job.cache_mode:
        return job.cache_mode, job.cache_mode_line
    if document.cache_mode:
        return document.cache_mode, document.cache_mode_line
    return None, (1, 1)


def _suppression_errors(document: Document) -> list[Finding]:
    findings: list[Finding] = []
    for item in document_suppressions(document):
        if item.valid:
            continue
        findings.append(
            make_finding(
                "GHA-SUP-001",
                document=document,
                message=f"Suppression comment is not valid: {item.error}.",
                line=item.line,
                column=1,
            )
        )
    return findings


def _locate(text: str, needle: str, fallback: tuple[int, int]) -> tuple[int, int]:
    lines = text.splitlines()
    start = max(fallback[0] - 1, 0)
    for index in range(start, len(lines)):
        column = lines[index].find(needle)
        if column >= 0:
            return index + 1, column + 1
    for index, line in enumerate(lines):
        column = line.find(needle)
        if column >= 0:
            return index + 1, column + 1
    return fallback
