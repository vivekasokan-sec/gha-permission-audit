"""Find workflow and composite-action files without walking dependency trees."""

from __future__ import annotations

from pathlib import Path

_IGNORE = frozenset(
    {
        ".git",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".venv",
        "__pycache__",
        "build",
        "dist",
        "node_modules",
        "samples",
        "tests",
        "venv",
    }
)


class DiscoverError(FileNotFoundError):
    pass


def discover(path: Path) -> list[Path]:
    if not path.exists():
        raise DiscoverError(path)
    if path.is_file():
        return [path]
    found: list[Path] = []
    workflows = _workflow_dir(path)
    if workflows is not None:
        found.extend(sorted(workflows.glob("*.yml")))
        found.extend(sorted(workflows.glob("*.yaml")))
    else:
        found.extend(sorted(path.glob("*.yml")))
        found.extend(sorted(path.glob("*.yaml")))
    for pattern in ("action.yml", "action.yaml"):
        for candidate in sorted(path.rglob(pattern)):
            if _ignored(candidate, path):
                continue
            found.append(candidate)
    unique: list[Path] = []
    seen: set[Path] = set()
    for item in found:
        resolved = item.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        unique.append(item)
    return unique


def collect(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    for path in paths:
        for found in discover(path):
            resolved = found.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            files.append(found)
    return files


def _workflow_dir(path: Path) -> Path | None:
    nested = path / ".github" / "workflows"
    if nested.is_dir():
        return nested
    if path.name == ".github" and (path / "workflows").is_dir():
        return path / "workflows"
    if path.name == "workflows":
        return path
    return None


def _ignored(candidate: Path, root: Path) -> bool:
    try:
        relative = candidate.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return any(part in _IGNORE for part in relative.parts)
