"""Score a labelled manifest. The rates are defined here and printed as-is."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from gha_permission_audit.analyze import audit
from gha_permission_audit.models import Options


@dataclass(frozen=True)
class Score:
    labelled_files: int
    clean_files: int
    vulnerable_files: int
    expected: int
    detected: int
    detection_rate: str
    clean_files_with_findings: int
    clean_file_false_positive_rate: str
    unexpected_findings: int


def score_labelled(root: Path, options: Options | None = None) -> Score:
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files = manifest["files"]
    if not isinstance(files, list):
        raise ValueError("manifest files must be a list")
    expected = 0
    detected = 0
    unexpected = 0
    clean = 0
    clean_hits = 0
    vulnerable = 0
    chosen = options or Options()
    for entry in files:
        if not isinstance(entry, dict):
            raise ValueError("manifest entry must be an object")
        relative = entry["path"]
        raw_expect = entry.get("expect", {})
        if not isinstance(relative, str) or not isinstance(raw_expect, dict):
            raise ValueError("manifest entry needs a path and an expect object")
        expect = {str(rule): int(count) for rule, count in raw_expect.items()}
        result = audit([root / relative], chosen)
        counts = Counter(item.rule_id for item in result.findings)
        if expect:
            vulnerable += 1
        else:
            clean += 1
            if counts:
                clean_hits += 1
        for rule, minimum in expect.items():
            expected += minimum
            detected += min(counts.get(rule, 0), minimum)
            extra = counts.get(rule, 0) - minimum
            if extra > 0:
                unexpected += extra
        for rule, count in counts.items():
            if rule not in expect:
                unexpected += count
    return Score(
        labelled_files=len(files),
        clean_files=clean,
        vulnerable_files=vulnerable,
        expected=expected,
        detected=detected,
        detection_rate=_rate(detected, expected),
        clean_files_with_findings=clean_hits,
        clean_file_false_positive_rate=_rate(clean_hits, clean),
        unexpected_findings=unexpected,
    )


def format_score(score: Score) -> str:
    return "\n".join(
        (
            "definitions:",
            "  detection_rate = detected / expected",
            "  expected = sum of minimum counts in manifest.json",
            "  detected = matching findings, capped at each minimum",
            "  clean_file_false_positive_rate = clean files with any finding / clean files",
            "  unexpected_findings = findings with a rule that was not expected, "
            "plus extras above a minimum",
            f"labelled_files: {score.labelled_files}",
            f"clean_files: {score.clean_files}",
            f"vulnerable_files: {score.vulnerable_files}",
            f"expected: {score.expected}",
            f"detected: {score.detected}",
            f"detection_rate: {score.detection_rate}",
            f"clean_files_with_findings: {score.clean_files_with_findings}",
            f"clean_file_false_positive_rate: {score.clean_file_false_positive_rate}",
            f"unexpected_findings: {score.unexpected_findings}",
        )
    )


def _rate(numerator: int, denominator: int) -> str:
    if denominator == 0:
        return "0.000"
    return f"{numerator / denominator:.3f}"
