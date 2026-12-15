"""Command line. The default command scans paths. score and list-rules are explicit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from gha_permission_audit import AUTHORIZED_USE, __version__
from gha_permission_audit.analyze import DiscoverError, audit
from gha_permission_audit.models import SEVERITY_RANK, Finding, Options, Severity
from gha_permission_audit.report import render
from gha_permission_audit.rules import RULES
from gha_permission_audit.score import format_score, score_labelled

_FAIL_ON = ("none", "note", "low", "medium", "high", "critical")


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["score"]:
        return _score(args[1:])
    if args[:1] == ["list-rules"]:
        return _list_rules(args[1:])
    return _scan(args)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gha-permission-audit",
        description=(
            "Statically audit GitHub Actions workflows and composite actions for "
            "token permissions and supply-chain risk. " + AUTHORIZED_USE
        ),
        epilog=AUTHORIZED_USE,
    )
    parser.add_argument("paths", nargs="*", type=Path, help="files or directories (default: .)")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("--fail-on", choices=_FAIL_ON, default="high")
    parser.add_argument("--output", type=Path)
    parser.add_argument(
        "--repo-visibility",
        choices=("public", "private", "unknown"),
        default="unknown",
        help="private lowers GHA-RUN-001 from high to medium",
    )
    parser.add_argument(
        "--no-suggestions",
        action="store_true",
        help="omit least-privilege suggestions from the report",
    )
    parser.add_argument(
        "--version", action="version", version=f"gha-permission-audit {__version__}"
    )
    return parser


def _scan(argv: list[str]) -> int:
    parser = build_parser()
    namespace = parser.parse_args(argv)
    paths = list(namespace.paths) or [Path(".")]
    options = Options(
        repo_visibility=namespace.repo_visibility,
        fail_on=namespace.fail_on,
        show_suggestions=not namespace.no_suggestions,
    )
    try:
        result = audit(paths, options)
    except DiscoverError as exc:
        print(f"path not found: {exc}", file=sys.stderr)
        return 2
    if not result.documents:
        print("no workflow or action files found", file=sys.stderr)
        return 2
    text = render(result, namespace.format, show_suggestions=options.show_suggestions)
    if namespace.output:
        namespace.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return _exit_code(result.findings, namespace.fail_on)


def _score(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="gha-permission-audit score",
        description="Score a labelled sample manifest. " + AUTHORIZED_USE,
        epilog=AUTHORIZED_USE,
    )
    parser.add_argument("root", type=Path)
    parser.add_argument(
        "--repo-visibility",
        choices=("public", "private", "unknown"),
        default="unknown",
    )
    namespace = parser.parse_args(argv)
    manifest = namespace.root / "manifest.json"
    if not manifest.is_file():
        print(f"manifest not found: {manifest}", file=sys.stderr)
        return 2
    try:
        scored = score_labelled(namespace.root, Options(repo_visibility=namespace.repo_visibility))
    except (OSError, ValueError) as exc:
        print(f"could not score manifest: {exc}", file=sys.stderr)
        return 2
    print(format_score(scored))
    return 0


def _list_rules(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="gha-permission-audit list-rules",
        description="List rule ids. " + AUTHORIZED_USE,
        epilog=AUTHORIZED_USE,
    )
    parser.parse_args(argv)
    for rule in RULES.values():
        print(f"{rule.id}\t{rule.default_severity.value}\t{rule.name}")
    return 0


def _exit_code(findings: tuple[Finding, ...], fail_on: str) -> int:
    if fail_on == "none":
        return 0
    threshold = SEVERITY_RANK[Severity(fail_on)]
    for finding in findings:
        if SEVERITY_RANK[finding.severity] >= threshold:
            return 1
    return 0
