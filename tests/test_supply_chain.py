"""Pins, catalog entries, and the public-scan counter."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any, cast

from gha_permission_audit.catalog import lookup_action

ROOT = Path(__file__).resolve().parents[1]
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
SETUP = "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"


def test_scorecard_catalog_matches_the_published_readme() -> None:
    effect = lookup_action("ossf/scorecard-action", {})
    assert effect is not None
    assert effect.scopes == {
        "checks": "read",
        "contents": "read",
        "id-token": "write",
        "issues": "read",
        "pull-requests": "read",
        "security-events": "write",
    }


def test_our_workflows_pin_checkout_and_drop_persisted_credentials() -> None:
    workflows = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    assert workflows
    for path in workflows:
        text = path.read_text(encoding="utf-8")
        assert "permissions:" in text
        assert "contents: read" in text
        assert CHECKOUT in text
        assert "persist-credentials: false" in text
        assert "example-org" not in text
    examples = (ROOT / "examples" / "workflow.yml").read_text(encoding="utf-8")
    assert CHECKOUT in examples
    assert SETUP in examples
    assert "persist-credentials: false" in examples


def test_placeholder_org_names_are_gone() -> None:
    banned = ("example-org", "example.invalid", "vivekasokan.lab", "VIVEKASOKAN")
    roots = [ROOT / "src", ROOT / "samples", ROOT / "examples", ROOT / ".github", ROOT / "docs"]
    for folder in roots:
        for path in folder.rglob("*"):
            if not path.is_file() or path.suffix not in {".py", ".yml", ".yaml", ".md"}:
                continue
            text = path.read_text(encoding="utf-8")
            for token in banned:
                assert token not in text, f"{token} in {path}"


def test_public_counts_in_the_readme_match_the_aggregate() -> None:
    aggregate_path = ROOT / "validation" / "public-aggregate.json"
    aggregate = json.loads(aggregate_path.read_text(encoding="utf-8"))
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    validation = (ROOT / "VALIDATION.md").read_text(encoding="utf-8")
    lines = {
        "public_repos": aggregate["repos_scanned"],
        "public_workflow_files": aggregate["workflow_files"],
        "public_pin_findings": aggregate["pin_findings"],
        "public_pin_misses": aggregate["pin_misses"],
        "public_pin_false_positives": aggregate["pin_false_positives"],
    }
    for key, value in lines.items():
        line = f"{key}: {value}"
        if key not in ("public_pin_misses", "public_pin_false_positives"):
            assert line in readme
        assert line in validation


def test_independent_pin_counter_catches_the_tag_and_not_the_sha() -> None:
    module = cast(Any, _scan_module())
    tag = module.summarize_paths(
        [ROOT / "samples" / "labelled" / "vulnerable" / "changed-files-tag.yml"]
    )
    sha = module.summarize_paths([ROOT / "samples" / "limits" / "changed-files-sha.yml"])
    assert tag["pin_findings"] == 1
    assert tag["pin_misses"] == 0
    assert tag["pin_false_positives"] == 0
    assert sha["pin_findings"] == 0
    assert sha["pin_unpinned"] == 0
    assert sha["pin_full_sha"] == 2


def test_demo_cast_shows_the_viveka_prompt() -> None:
    cast = (ROOT / "docs" / "demo" / "viveka-lab.cast").read_text(encoding="utf-8")
    assert "viveka@viveka-lab:~$" in cast
    assert "GHA-PIN-001" in cast
    assert "viveka-web" in cast
    assert "viveka-fts" not in cast
    compose = (ROOT / "lab" / "compose.yaml").read_text(encoding="utf-8")
    assert "hostname: VIVEKA-WEB" in compose
    assert "hostname: VIVEKA-CL1" in compose
    assert "VIVEKA-FTS" not in compose
    assert "VIVEKA-DC" not in compose
    client = compose.split("\n  viveka-cl1:", 1)[1].split("\n  viveka-lab:", 1)[0]
    assert "http.server" not in client
    assert "sleep" in client


def _scan_module() -> object:
    path = ROOT / "scripts" / "scan_public_corpus.py"
    spec = importlib.util.spec_from_file_location("scan_public_corpus", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
