"""Exact counts for every labelled file."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from gha_permission_audit.analyze import audit
from gha_permission_audit.models import Options
from gha_permission_audit.rules import RULES

ROOT = Path(__file__).resolve().parents[1]
LABELLED = ROOT / "samples" / "labelled"


def _files() -> list[dict[str, object]]:
    raw: object = json.loads((LABELLED / "manifest.json").read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    files = raw["files"]
    assert isinstance(files, list)
    typed: list[dict[str, object]] = []
    for entry in files:
        assert isinstance(entry, dict)
        typed.append(entry)
    return typed


def test_every_labelled_file_matches_its_expect() -> None:
    for entry in _files():
        relative = entry["path"]
        expect_raw = entry["expect"]
        assert isinstance(relative, str)
        assert isinstance(expect_raw, dict)
        expect = Counter({str(rule): int(count) for rule, count in expect_raw.items()})
        result = audit([LABELLED / relative], Options())
        counts = Counter(item.rule_id for item in result.findings)
        details = [
            (item.rule_id, item.severity.value, item.line, item.message) for item in result.findings
        ]
        assert counts == expect, (relative, details)


def test_every_rule_has_a_labelled_finding() -> None:
    seen: set[str] = set()
    for entry in _files():
        expect_raw = entry["expect"]
        assert isinstance(expect_raw, dict)
        seen.update(str(rule) for rule in expect_raw)
    assert seen == set(RULES)
