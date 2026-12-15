"""Walk files, suggest permissions, then apply rules and suppressions."""

from __future__ import annotations

from pathlib import Path

from gha_permission_audit.discover import DiscoverError, collect
from gha_permission_audit.load import load_path
from gha_permission_audit.models import AuditResult, Document, Finding, JobSuggestion, Options
from gha_permission_audit.perm_checks import permission_findings
from gha_permission_audit.risk_checks import document_suppressions, risk_findings
from gha_permission_audit.rules import make_finding
from gha_permission_audit.suggest import suggest_document
from gha_permission_audit.suppressions import apply_suppressions


def audit(paths: list[Path], options: Options | None = None) -> AuditResult:
    chosen = options or Options()
    documents: list[Document] = []
    findings: list[Finding] = []
    suggestions: list[JobSuggestion] = []
    for path in collect(paths):
        document = load_path(path)
        if document.kind == "skip":
            continue
        documents.append(document)
        job_suggestions = () if document.parse_error else suggest_document(document)
        suggestions.extend(job_suggestions)
        findings.extend(_document_findings(document, chosen, job_suggestions))
    findings.sort(key=lambda item: (item.path, item.line, item.column, item.rule_id))
    return AuditResult(tuple(documents), tuple(findings), tuple(suggestions))


def _document_findings(
    document: Document,
    options: Options,
    suggestions: tuple[JobSuggestion, ...],
) -> list[Finding]:
    if document.parse_error:
        return [
            make_finding(
                "GHA-PARSE-001",
                document=document,
                message=document.parse_error,
                line=1,
                column=1,
            )
        ]
    raw = permission_findings(document, suggestions)
    raw.extend(risk_findings(document, options))
    return apply_suppressions(raw, document_suppressions(document))


__all__ = ["DiscoverError", "audit"]
