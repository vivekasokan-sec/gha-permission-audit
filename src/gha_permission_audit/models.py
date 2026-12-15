"""Shared data types. Workflow objects are immutable after parsing."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


class Severity(Enum):
    NOTE = "note"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.NOTE: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    path: str
    line: int
    column: int
    fix: str
    rationale: str
    job_id: str | None = None
    suggestion: str | None = None
    docs: tuple[str, ...] = ()
    cwe: tuple[str, ...] = ()
    owasp: tuple[str, ...] = ()
    attack: tuple[str, ...] = ()


@dataclass(frozen=True)
class Permissions:
    """A permissions block as written, plus where each scope key sits."""

    kind: str
    scopes: dict[str, str]
    line: int
    column: int
    scope_lines: dict[str, tuple[int, int]] = field(default_factory=dict)
    raw: str | None = None


@dataclass(frozen=True)
class Step:
    name: str | None
    uses: str | None
    run: str | None
    shell: str | None
    with_values: dict[str, str]
    with_lines: dict[str, tuple[int, int]]
    env: dict[str, str]
    if_expr: str | None
    line: int
    column: int
    uses_line: tuple[int, int]
    run_line: tuple[int, int]


@dataclass(frozen=True)
class Job:
    job_id: str
    name: str | None
    permissions: Permissions | None
    runs_on: tuple[str, ...]
    runs_on_line: tuple[int, int]
    matrix_values: tuple[str, ...]
    steps: tuple[Step, ...]
    uses: str | None
    uses_line: tuple[int, int]
    secrets_inherit: bool
    secrets_line: tuple[int, int]
    if_expr: str | None
    cache_mode: str | None
    cache_mode_line: tuple[int, int]
    env: dict[str, str]
    line: int
    column: int


@dataclass(frozen=True)
class Document:
    path: Path
    display_path: str
    text: str
    kind: str
    name: str | None
    events: frozenset[str]
    permissions: Permissions | None
    cache_mode: str | None
    cache_mode_line: tuple[int, int]
    jobs: tuple[Job, ...]
    action_image: str | None
    action_image_line: tuple[int, int]
    lockfile_onboarded: bool
    parse_error: str | None


@dataclass(frozen=True)
class Options:
    repo_visibility: str = "unknown"
    fail_on: str = "high"
    show_suggestions: bool = True


@dataclass(frozen=True)
class JobSuggestion:
    path: str
    job_id: str
    confidence: str
    permissions: dict[str, str]
    reasons: tuple[str, ...]
    unknown_steps: tuple[str, ...]


@dataclass(frozen=True)
class AuditResult:
    documents: tuple[Document, ...]
    findings: tuple[Finding, ...]
    suggestions: tuple[JobSuggestion, ...]
