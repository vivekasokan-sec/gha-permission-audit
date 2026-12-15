"""Text, JSON, and SARIF 2.1.0 renderers."""

from __future__ import annotations

import json
from dataclasses import replace

from gha_permission_audit import __version__
from gha_permission_audit.models import AuditResult, Finding, JobSuggestion, Severity
from gha_permission_audit.rules import RULES

_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_INFO = "https://docs.github.com/en/actions/reference/security/secure-use"


def render(result: AuditResult, fmt: str, *, show_suggestions: bool) -> str:
    findings = result.findings
    suggestions = result.suggestions
    if not show_suggestions:
        findings = tuple(replace(item, suggestion=None) for item in findings)
        suggestions = ()
    if fmt == "json":
        return _json(findings, suggestions)
    if fmt == "sarif":
        return _sarif(findings, suggestions)
    return _text(findings)


def _text(findings: tuple[Finding, ...]) -> str:
    if not findings:
        return "no findings\n"
    blocks: list[str] = []
    for finding in findings:
        lines = [
            (
                f"{finding.path}:{finding.line}:{finding.column}: "
                f"{finding.severity.value}: {finding.rule_id}: {finding.message}"
            ),
            f"  fix: {finding.fix}",
        ]
        if finding.suggestion:
            lines.append("  suggestion:")
            lines.extend(f"    {line}" for line in finding.suggestion.splitlines())
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) + "\n"


def _json(findings: tuple[Finding, ...], suggestions: tuple[JobSuggestion, ...]) -> str:
    payload = {
        "tool": {"name": "gha-permission-audit", "version": __version__},
        "findings": [_finding_json(item) for item in findings],
        "suggestions": [_suggestion_json(item) for item in suggestions],
    }
    return json.dumps(payload, indent=2) + "\n"


def _finding_json(finding: Finding) -> dict[str, object]:
    return {
        "rule_id": finding.rule_id,
        "severity": finding.severity.value,
        "message": finding.message,
        "path": finding.path,
        "line": finding.line,
        "column": finding.column,
        "job_id": finding.job_id,
        "fix": finding.fix,
        "rationale": finding.rationale,
        "suggestion": finding.suggestion,
        "docs": list(finding.docs),
        "cwe": list(finding.cwe),
        "owasp": list(finding.owasp),
        "attack": list(finding.attack),
    }


def _suggestion_json(item: JobSuggestion) -> dict[str, object]:
    return {
        "path": item.path,
        "job_id": item.job_id,
        "confidence": item.confidence,
        "permissions": item.permissions,
        "reasons": list(item.reasons),
        "unknown_steps": list(item.unknown_steps),
    }


def _sarif(findings: tuple[Finding, ...], suggestions: tuple[JobSuggestion, ...]) -> str:
    rules = [_rule_sarif(rule_id) for rule_id in RULES]
    index = {rule_id: position for position, rule_id in enumerate(RULES)}
    results = []
    for finding in findings:
        message = finding.message + "\n\nFix: " + finding.fix
        if finding.suggestion:
            message += "\n\nSuggestion:\n" + finding.suggestion
        results.append(
            {
                "ruleId": finding.rule_id,
                "ruleIndex": index[finding.rule_id],
                "level": sarif_level(finding.severity),
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.path},
                            "region": {
                                "startLine": finding.line,
                                "startColumn": finding.column,
                            },
                        }
                    }
                ],
                "properties": {
                    "cwe": list(finding.cwe),
                    "owasp": list(finding.owasp),
                    "attack": list(finding.attack),
                },
            }
        )
    payload = {
        "version": "2.1.0",
        "$schema": _SCHEMA,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "gha-permission-audit",
                        "version": __version__,
                        "informationUri": _INFO,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {"suggestions": [_suggestion_json(item) for item in suggestions]},
            }
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def _rule_sarif(rule_id: str) -> dict[str, object]:
    rule = RULES[rule_id]
    body: dict[str, object] = {
        "id": rule.id,
        "name": rule.name,
        "shortDescription": {"text": rule.name},
        "fullDescription": {"text": rule.rationale},
        "help": {"text": rule.fix},
        "defaultConfiguration": {"level": sarif_level(rule.default_severity)},
        "properties": {
            "cwe": list(rule.cwe),
            "owasp": list(rule.owasp),
            "attack": list(rule.attack),
            "tags": ["security"],
        },
    }
    if rule.docs:
        body["helpUri"] = rule.docs[0]
    return body


def sarif_level(severity: Severity) -> str:
    if severity in {Severity.CRITICAL, Severity.HIGH}:
        return "error"
    if severity is Severity.MEDIUM:
        return "warning"
    return "note"
