"""Scan public workflow files at pinned commits and keep counts only.

``validation/corpus.lock`` stores repository coordinates so the scan can be
repeated. ``validation/public-aggregate.json`` stores counts. Neither file
is a list of vulnerable projects, and this script never prints a repository
name next to a finding.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gha_permission_audit.analyze import audit  # noqa: E402
from gha_permission_audit.models import AuditResult, Document  # noqa: E402
from gha_permission_audit.suppressions import parse_suppressions  # noqa: E402
from gha_permission_audit.uses import UsesRef, is_full_sha, parse_uses  # noqa: E402

CACHE = Path("/tmp/gha-permission-audit-corpus")
LOCK = ROOT / "validation" / "corpus.lock"
AGGREGATE = ROOT / "validation" / "public-aggregate.json"
CANDIDATES = ROOT / "validation" / "repos.txt"
TARGET = 50
FETCH_TIMEOUT = 90
RESOLVE_TIMEOUT = 30
_FULL_SHA = re.compile(r"[0-9a-fA-F]{40}")
_DIGEST = re.compile(r"[0-9a-fA-F]{64}")
_SHORT_SHA = re.compile(r"[0-9a-fA-F]{4,39}")
COUNT_KEYS = (
    "repos_scanned",
    "workflow_files",
    "findings_total",
    "pin_uses",
    "pin_full_sha",
    "pin_unpinned",
    "pin_waived_by_lockfile",
    "pin_suppressed",
    "pin_findings",
    "pin_misses",
    "pin_false_positives",
    "pin_findings_unmatched",
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="re-scan the lock file and compare counts",
    )
    parser.add_argument("--workers", type=int, default=6)
    args = parser.parse_args(argv)
    if args.check:
        return _check(args.workers)
    return _scan(args.workers)


def _scan(workers: int) -> int:
    kept: list[tuple[str, str]] = []
    pending = _candidates()
    index = 0
    while len(kept) < TARGET and index < len(pending):
        window = pending[index : index + workers]
        index += len(window)
        resolved = _resolve_many(window, workers)
        fetched = _fetch_many(resolved, workers)
        for slug in window:
            row = fetched.get(slug)
            if row is None:
                continue
            kept.append(row)
            if len(kept) == TARGET:
                break
        print(f"kept {len(kept)}", file=sys.stderr)
    if len(kept) < TARGET:
        print(f"only kept {len(kept)} repositories", file=sys.stderr)
        return 1
    summary = _summarize_locked(kept)
    _write_lock(kept)
    _write_aggregate(summary)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _check(workers: int) -> int:
    locked = _read_lock()
    if len(locked) != TARGET:
        print(f"lock has {len(locked)} rows, expected {TARGET}", file=sys.stderr)
        return 1
    fetched = _fetch_many(locked, workers)
    missing = [slug for slug, _sha in locked if slug not in fetched]
    if missing:
        print(f"failed to fetch {len(missing)} locked repositories", file=sys.stderr)
        return 1
    summary = _summarize_locked(locked)
    saved = json.loads(AGGREGATE.read_text(encoding="utf-8"))
    drift = _drift(saved, summary)
    if drift:
        print(json.dumps(drift, indent=2, sort_keys=True), file=sys.stderr)
        return 1
    print(json.dumps({key: summary[key] for key in COUNT_KEYS}, indent=2, sort_keys=True))
    return 0


def _candidates() -> list[str]:
    rows: list[str] = []
    seen: set[str] = set()
    for raw in CANDIDATES.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line in seen:
            continue
        seen.add(line)
        rows.append(line)
    return rows


def _resolve_many(slugs: list[str], workers: int) -> list[tuple[str, str]]:
    found: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_resolve, slug): slug for slug in slugs}
        for future in as_completed(futures):
            slug = futures[future]
            sha = future.result()
            if sha:
                found[slug] = sha
    return [(slug, found[slug]) for slug in slugs if slug in found]


def _resolve(slug: str) -> str | None:
    url = f"https://github.com/{slug}.git"
    try:
        completed = subprocess.run(
            ["git", "ls-remote", url, "HEAD"],
            check=False,
            capture_output=True,
            text=True,
            timeout=RESOLVE_TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    line = completed.stdout.strip().splitlines()
    if not line:
        return None
    sha = line[0].split()[0]
    if not is_full_sha(sha):
        return None
    return sha


def _fetch_many(rows: list[tuple[str, str]], workers: int) -> dict[str, tuple[str, str]]:
    found: dict[str, tuple[str, str]] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_fetch, slug, sha): slug for slug, sha in rows}
        for future in as_completed(futures):
            slug = futures[future]
            if future.result():
                sha = dict(rows)[slug]
                found[slug] = (slug, sha)
    return found


def _fetch(slug: str, sha: str) -> bool:
    dest = CACHE / slug.replace("/", "__")
    marker = dest / ".sha"
    workflows = dest / ".github" / "workflows"
    cached = marker.is_file() and marker.read_text(encoding="utf-8").strip() == sha
    if cached and _has_workflow(workflows):
        return True
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    url = f"https://github.com/{slug}.git"
    steps = (
        ["init", "-q"],
        ["remote", "add", "origin", url],
        ["sparse-checkout", "init", "--cone"],
        ["sparse-checkout", "set", ".github/workflows"],
        ["fetch", "--depth", "1", "--filter=blob:none", "origin", sha],
        ["checkout", "--detach", "FETCH_HEAD"],
    )
    for args in steps:
        try:
            completed = subprocess.run(
                ["git", "-c", "advice.detachedHead=false", *args],
                cwd=dest,
                check=False,
                capture_output=True,
                text=True,
                timeout=FETCH_TIMEOUT,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        if completed.returncode != 0:
            return False
    if not _has_workflow(workflows):
        return False
    marker.write_text(sha + "\n", encoding="utf-8")
    return True


def _has_workflow(workflows: Path) -> bool:
    if not workflows.is_dir():
        return False
    return any(workflows.glob("*.yml")) or any(workflows.glob("*.yaml"))


def _summarize_locked(rows: list[tuple[str, str]]) -> dict[str, object]:
    merged = _empty_summary()
    for slug, _sha in rows:
        workflows = CACHE / slug.replace("/", "__") / ".github" / "workflows"
        piece = summarize_paths([workflows])
        _add_summary(merged, piece)
    merged["repos_scanned"] = len(rows)
    return merged


def summarize_paths(paths: list[Path]) -> dict[str, object]:
    result = audit([path for path in paths if path.exists()])
    return summarize_result(result)


def summarize_result(result: AuditResult) -> dict[str, object]:
    summary = _empty_summary()
    summary["workflow_files"] = len(result.documents)
    by_rule: Counter[str] = Counter(item.rule_id for item in result.findings)
    summary["findings_total"] = sum(by_rule.values())
    summary["findings_by_rule"] = dict(sorted(by_rule.items()))
    kinds: Counter[str] = Counter()
    pin_lines: dict[tuple[str, int], str] = {}
    for document in result.documents:
        for raw, line, _column, reusable in _uses_sites(document):
            parsed = parse_uses(raw)
            if parsed.kind in {"local", "invalid"}:
                continue
            kinds[ref_kind(parsed)] += 1
            summary["pin_uses"] = int(summary["pin_uses"]) + 1
            if _independently_pinned(raw):
                summary["pin_full_sha"] = int(summary["pin_full_sha"]) + 1
                pin_lines[(document.display_path, line)] = "pinned"
                continue
            waived = parsed.kind == "action" and document.lockfile_onboarded and not reusable
            if waived:
                summary["pin_waived_by_lockfile"] = int(summary["pin_waived_by_lockfile"]) + 1
                pin_lines[(document.display_path, line)] = "waived"
                continue
            if _pin_suppressed(document, line):
                summary["pin_suppressed"] = int(summary["pin_suppressed"]) + 1
                pin_lines[(document.display_path, line)] = "suppressed"
                continue
            summary["pin_unpinned"] = int(summary["pin_unpinned"]) + 1
            pin_lines[(document.display_path, line)] = "unpinned"
    for finding in result.findings:
        if finding.rule_id != "GHA-PIN-001":
            continue
        summary["pin_findings"] = int(summary["pin_findings"]) + 1
        state = pin_lines.get((finding.path, finding.line))
        if state == "pinned":
            summary["pin_false_positives"] = int(summary["pin_false_positives"]) + 1
        elif state == "unpinned":
            pin_lines[(finding.path, finding.line)] = "caught"
        elif state is None:
            summary["pin_findings_unmatched"] = int(summary["pin_findings_unmatched"]) + 1
    summary["pin_misses"] = sum(1 for state in pin_lines.values() if state == "unpinned")
    summary["pin_ref_kinds"] = dict(sorted(kinds.items()))
    return summary


def _independently_pinned(raw: str) -> bool:
    """Pin rule used by the corpus check, separate from the auditor's helper."""
    text = raw.strip()
    if text.startswith("docker://"):
        marker = "@sha256:"
        if marker not in text:
            return False
        return _DIGEST.fullmatch(text.rsplit(marker, 1)[1]) is not None
    if "@" not in text:
        return False
    return _FULL_SHA.fullmatch(text.rsplit("@", 1)[1]) is not None


def ref_kind(parsed: UsesRef) -> str:
    if parsed.kind == "docker":
        return "docker-digest" if _independently_pinned(parsed.raw) else "docker-tag"
    if parsed.ref is None:
        return "missing-ref"
    if is_full_sha(parsed.ref):
        return "full-sha"
    if _SHORT_SHA.fullmatch(parsed.ref):
        return "short-sha"
    if parsed.ref.startswith("v") or any(char.isdigit() for char in parsed.ref):
        return "tag-like"
    return "name"


def _uses_sites(document: Document) -> list[tuple[str, int, int, bool]]:
    sites: list[tuple[str, int, int, bool]] = []
    if document.action_image and document.action_image.startswith("docker://"):
        line, column = document.action_image_line
        sites.append((document.action_image, line, column, False))
    for job in document.jobs:
        if job.uses:
            line, column = job.uses_line
            sites.append((job.uses, line, column, True))
        for step in job.steps:
            if step.uses:
                line, column = step.uses_line
                sites.append((step.uses, line, column, False))
    return sites


def _pin_suppressed(document: Document, line: int) -> bool:
    for item in parse_suppressions(document.text):
        if not item.valid or "GHA-PIN-001" not in item.rules:
            continue
        if item.line == line or item.line == line - 1:
            return True
    return False


def _empty_summary() -> dict[str, object]:
    summary: dict[str, object] = {key: 0 for key in COUNT_KEYS}
    summary["findings_by_rule"] = {}
    summary["pin_ref_kinds"] = {}
    summary["date"] = "2026-12-15"
    summary["scope"] = "workflow files under .github/workflows only"
    return summary


def _add_summary(total: dict[str, object], piece: dict[str, object]) -> None:
    for key in COUNT_KEYS:
        if key == "repos_scanned":
            continue
        total[key] = int(total[key]) + int(piece[key])
    rules: Counter[str] = Counter()
    rules.update(total["findings_by_rule"])  # type: ignore[arg-type]
    rules.update(piece["findings_by_rule"])  # type: ignore[arg-type]
    total["findings_by_rule"] = dict(sorted(rules.items()))
    kinds: Counter[str] = Counter()
    kinds.update(total["pin_ref_kinds"])  # type: ignore[arg-type]
    kinds.update(piece["pin_ref_kinds"])  # type: ignore[arg-type]
    total["pin_ref_kinds"] = dict(sorted(kinds.items()))


def _write_lock(rows: list[tuple[str, str]]) -> None:
    lines = [
        "# Pinned commits for the public workflow scan.",
        "# These are dataset coordinates, not a vulnerability list.",
        "# date: 2026-12-15",
        "",
    ]
    lines.extend(f"{slug} {sha}" for slug, sha in rows)
    LOCK.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _read_lock() -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    for raw in LOCK.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        slug, sha = line.split()
        rows.append((slug, sha))
    return rows


def _write_aggregate(summary: dict[str, object]) -> None:
    AGGREGATE.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _drift(saved: dict[str, object], fresh: dict[str, object]) -> dict[str, object]:
    drift: dict[str, object] = {}
    for key in (*COUNT_KEYS, "findings_by_rule", "pin_ref_kinds"):
        if saved.get(key) != fresh.get(key):
            drift[key] = {"saved": saved.get(key), "fresh": fresh.get(key)}
    return drift


if __name__ == "__main__":
    raise SystemExit(main())
