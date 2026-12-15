"""Per-job permission suggestion derived from steps."""

from __future__ import annotations

from gha_permission_audit.catalog import lookup_action
from gha_permission_audit.commands import analyze_run
from gha_permission_audit.models import Document, Job, JobSuggestion
from gha_permission_audit.scopes import merge_scopes
from gha_permission_audit.uses import parse_uses


def suggest_document(doc: Document) -> tuple[JobSuggestion, ...]:
    if doc.kind != "workflow" or doc.parse_error:
        return ()
    return tuple(suggest_job(doc, job) for job in doc.jobs)


def suggest_job(doc: Document, job: Job) -> JobSuggestion:
    scopes: dict[str, str] = {}
    reasons: list[str] = []
    unknown: list[str] = []
    if job.uses:
        unknown.append(job.uses)
        reasons.append(
            "This job calls a reusable workflow. The callee's steps are not in "
            "this file, so no scope was inferred from them."
        )
    for step in job.steps:
        if step.uses:
            parsed = parse_uses(step.uses)
            if parsed.kind in {"local", "docker", "invalid"} or parsed.action_id is None:
                unknown.append(step.uses)
            else:
                need = lookup_action(parsed.action_id, step.with_values)
                if need is None:
                    unknown.append(step.uses)
                else:
                    scopes = merge_scopes(scopes, need.scopes)
                    reasons.extend(need.reasons)
        if step.run:
            effect = analyze_run(step.run)
            scopes = merge_scopes(scopes, effect.scopes)
            reasons.extend(effect.reasons)
            if effect.opaque:
                label = step.name or "run step"
                unknown.append(label)
                reasons.append(
                    f"{label} contains a command this catalog does not classify, "
                    "so extra write scopes on the job are not called over-broad."
                )
    unique_reasons = tuple(dict.fromkeys(reasons))
    confidence = "partial" if unknown else "complete"
    return JobSuggestion(
        path=doc.display_path,
        job_id=job.job_id,
        confidence=confidence,
        permissions=scopes,
        reasons=unique_reasons,
        unknown_steps=tuple(dict.fromkeys(unknown)),
    )
