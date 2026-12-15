"""Load a workflow or composite action. YAML 1.2, so `on` stays a string."""

from __future__ import annotations

from pathlib import Path
from typing import cast

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from gha_permission_audit.models import Document, Job, Permissions, Step


def parse_yaml(text: str) -> object:
    loader = YAML(typ="rt")
    loader.version = (1, 2)
    loaded = cast(object, loader.load(text))
    return loaded


def load_path(path: Path) -> Document:
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        return _error(path, text="", message=f"file is not UTF-8: {exc}")
    return parse_document(path, text)


def parse_document(path: Path, text: str) -> Document:
    try:
        data = parse_yaml(text)
    except YAMLError as exc:
        first = str(exc).splitlines()[0] if str(exc) else "invalid YAML"
        return _error(path, text, f"YAML parse error: {first}")
    if data is None:
        return _error(path, text, "YAML document is empty")
    if not isinstance(data, dict):
        if _looks_like_workflow_path(path) or path.name in {"action.yml", "action.yaml"}:
            return _error(path, text, "workflow or action file is not a YAML mapping")
        return _skip(path, text)
    kind = _kind(path, data)
    if kind == "skip":
        return _skip(path, text)
    permissions = _permissions(data.get("permissions"), data, "permissions")
    events = _events(data.get("on"))
    cache_mode, cache_line = _cache_mode(data)
    raw_jobs = _jobs(data.get("jobs")) if kind == "workflow" else (_composite_job(data),)
    jobs: tuple[Job, ...] = tuple(job for job in raw_jobs if job is not None)
    image, image_line = _action_image(data) if kind == "action" else (None, (1, 1))
    return Document(
        path=path,
        display_path=_display(path),
        text=text,
        kind=kind,
        name=_optional_str(data.get("name")),
        events=events,
        permissions=permissions,
        cache_mode=cache_mode,
        cache_mode_line=cache_line,
        jobs=jobs,
        action_image=image,
        action_image_line=image_line,
        lockfile_onboarded=_lockfile_onboarded(path),
        parse_error=None,
    )


def _error(path: Path, text: str, message: str) -> Document:
    return Document(
        path=path,
        display_path=_display(path),
        text=text,
        kind="invalid",
        name=None,
        events=frozenset(),
        permissions=None,
        cache_mode=None,
        cache_mode_line=(1, 1),
        jobs=(),
        action_image=None,
        action_image_line=(1, 1),
        lockfile_onboarded=False,
        parse_error=message,
    )


def _skip(path: Path, text: str) -> Document:
    return Document(
        path=path,
        display_path=_display(path),
        text=text,
        kind="skip",
        name=None,
        events=frozenset(),
        permissions=None,
        cache_mode=None,
        cache_mode_line=(1, 1),
        jobs=(),
        action_image=None,
        action_image_line=(1, 1),
        lockfile_onboarded=False,
        parse_error=None,
    )


def _kind(path: Path, data: dict[object, object]) -> str:
    runs = data.get("runs")
    if path.name in {"action.yml", "action.yaml"} or (isinstance(runs, dict) and "using" in runs):
        return "action"
    if "jobs" in data or "on" in data or _looks_like_workflow_path(path):
        return "workflow"
    return "skip"


def _looks_like_workflow_path(path: Path) -> bool:
    return path.parent.name == "workflows"


def _events(value: object) -> frozenset[str]:
    if isinstance(value, str):
        return frozenset({value})
    if isinstance(value, list):
        return frozenset(item for item in value if isinstance(item, str))
    if isinstance(value, dict):
        return frozenset(str(key) for key in value)
    return frozenset()


def _jobs(value: object) -> tuple[Job | None, ...]:
    if not isinstance(value, dict):
        return ()
    jobs: list[Job | None] = []
    for key, raw in value.items():
        job_id = str(key)
        line, column = _position(value, job_id)
        if not isinstance(raw, dict):
            jobs.append(_empty_job(job_id, line, column))
            continue
        jobs.append(_job(job_id, raw, line, column))
    return tuple(jobs)


def _composite_job(data: dict[object, object]) -> Job | None:
    runs = data.get("runs")
    if not isinstance(runs, dict):
        return None
    using = str(runs.get("using", "")).lower()
    if using != "composite":
        return None
    steps = _steps(runs.get("steps"))
    line, column = _position(data, "runs")
    return _empty_job("composite", line, column, steps=steps)


def _empty_job(
    job_id: str,
    line: int,
    column: int,
    steps: tuple[Step, ...] = (),
) -> Job:
    return Job(
        job_id=job_id,
        name=None,
        permissions=None,
        runs_on=(),
        runs_on_line=(line, column),
        matrix_values=(),
        steps=steps,
        uses=None,
        uses_line=(line, column),
        secrets_inherit=False,
        secrets_line=(line, column),
        if_expr=None,
        cache_mode=None,
        cache_mode_line=(line, column),
        env={},
        line=line,
        column=column,
    )


def _job(job_id: str, raw: dict[object, object], line: int, column: int) -> Job:
    permissions = (
        _permissions(raw.get("permissions"), raw, "permissions") if "permissions" in raw else None
    )
    cache_mode, cache_line = _cache_mode(raw)
    secrets_inherit, secrets_line = _secrets(raw)
    uses = raw.get("uses")
    return Job(
        job_id=job_id,
        name=_optional_str(raw.get("name")),
        permissions=permissions,
        runs_on=_runs_on(raw.get("runs-on")),
        runs_on_line=_position(raw, "runs-on") if "runs-on" in raw else (line, column),
        matrix_values=_matrix_values(raw.get("strategy")),
        steps=_steps(raw.get("steps")),
        uses=uses if isinstance(uses, str) else None,
        uses_line=_position(raw, "uses") if isinstance(uses, str) else (line, column),
        secrets_inherit=secrets_inherit,
        secrets_line=secrets_line,
        if_expr=_optional_str(raw.get("if")),
        cache_mode=cache_mode,
        cache_mode_line=cache_line if cache_mode else (line, column),
        env=_string_map(raw.get("env")),
        line=line,
        column=column,
    )


def _steps(value: object) -> tuple[Step, ...]:
    if not isinstance(value, list):
        return ()
    steps: list[Step] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        line, column = _node_position(item)
        uses = item.get("uses")
        run = item.get("run")
        with_node = item.get("with")
        with_values = _string_map(with_node)
        with_lines = _key_positions(with_node) if isinstance(with_node, dict) else {}
        steps.append(
            Step(
                name=_optional_str(item.get("name")),
                uses=uses if isinstance(uses, str) else None,
                run=run if isinstance(run, str) else None,
                shell=_optional_str(item.get("shell")),
                with_values=with_values,
                with_lines=with_lines,
                env=_string_map(item.get("env")),
                if_expr=_optional_str(item.get("if")),
                line=line,
                column=column,
                uses_line=_position(item, "uses") if isinstance(uses, str) else (line, column),
                run_line=_position(item, "run") if isinstance(run, str) else (line, column),
            )
        )
    return tuple(steps)


def _permissions(value: object, parent: object, key: str) -> Permissions | None:
    if value is None and not (isinstance(parent, dict) and key in parent):
        return None
    line, column = _position(parent, key) if isinstance(parent, dict) else (1, 1)
    if isinstance(value, str):
        kind = value.strip().lower()
        if kind in {"read-all", "write-all"}:
            return Permissions(kind, {}, line, column, {}, value)
        return Permissions("invalid", {}, line, column, {}, value)
    if isinstance(value, dict):
        if not value:
            return Permissions("empty", {}, line, column, {}, None)
        scopes: dict[str, str] = {}
        scope_lines: dict[str, tuple[int, int]] = {}
        for raw_key, raw_level in value.items():
            scope = str(raw_key).strip().lower()
            scopes[scope] = _scalar(raw_level).strip().lower()
            scope_lines[scope] = _position(value, str(raw_key))
        return Permissions("map", scopes, line, column, scope_lines, None)
    return Permissions("invalid", {}, line, column, {}, _scalar(value) or None)


def _cache_mode(node: dict[object, object]) -> tuple[str | None, tuple[int, int]]:
    if "cache-mode" not in node:
        return None, (1, 1)
    value = node.get("cache-mode")
    if not isinstance(value, str):
        return None, _position(node, "cache-mode")
    return value.strip().lower(), _position(node, "cache-mode")


def _secrets(raw: dict[object, object]) -> tuple[bool, tuple[int, int]]:
    if "secrets" not in raw:
        return False, (1, 1)
    value = raw.get("secrets")
    line = _position(raw, "secrets")
    return isinstance(value, str) and value.strip().lower() == "inherit", line


def _runs_on(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list):
        return tuple(_scalar(item) for item in value if _scalar(item))
    if isinstance(value, dict):
        labels: list[str] = []
        group = value.get("group")
        if isinstance(group, str):
            labels.append(group)
        nested = value.get("labels")
        if isinstance(nested, str):
            labels.append(nested)
        elif isinstance(nested, list):
            labels.extend(_scalar(item) for item in nested if _scalar(item))
        return tuple(labels)
    return ()


def _matrix_values(strategy: object) -> tuple[str, ...]:
    if not isinstance(strategy, dict):
        return ()
    return tuple(_collect_strings(strategy.get("matrix")))


def _collect_strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        found: list[str] = []
        for item in value:
            found.extend(_collect_strings(item))
        return found
    if isinstance(value, dict):
        found = []
        for item in value.values():
            found.extend(_collect_strings(item))
        return found
    return []


def _action_image(data: dict[object, object]) -> tuple[str | None, tuple[int, int]]:
    runs = data.get("runs")
    if not isinstance(runs, dict) or "image" not in runs:
        return None, (1, 1)
    image = runs.get("image")
    if not isinstance(image, str):
        return None, _position(runs, "image")
    return image, _position(runs, "image")


def _string_map(value: object) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    result: dict[str, str] = {}
    for key, item in value.items():
        text = _scalar(item)
        if text:
            result[str(key)] = text
    return result


def _key_positions(value: dict[object, object]) -> dict[str, tuple[int, int]]:
    return {str(key): _position(value, str(key)) for key in value}


def _optional_str(value: object) -> str | None:
    if isinstance(value, str):
        return value
    return None


def _scalar(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    if isinstance(value, int | float):
        return str(value)
    return ""


def _position(node: object, key: str) -> tuple[int, int]:
    lc = getattr(node, "lc", None)
    key_fn = getattr(lc, "key", None)
    if callable(key_fn):
        try:
            located = key_fn(key)
        except (KeyError, AttributeError, TypeError):
            located = None
        if isinstance(located, tuple) and len(located) >= 2:
            line, column = located[0], located[1]
            if isinstance(line, int) and isinstance(column, int):
                return line + 1, column + 1
    return _node_position(node)


def _node_position(node: object) -> tuple[int, int]:
    lc = getattr(node, "lc", None)
    line = getattr(lc, "line", None)
    column = getattr(lc, "col", None)
    if isinstance(line, int) and isinstance(column, int):
        return line + 1, column + 1
    return 1, 1


def _display(path: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return resolved.as_posix()


def _lockfile_onboarded(path: Path) -> bool:
    resolved = path.resolve()
    current = resolved.parent
    for parent in (current, *current.parents):
        lock = parent / ".github" / "workflows" / "actions.lock"
        if not lock.is_file():
            continue
        try:
            relative = resolved.relative_to(parent).as_posix()
        except ValueError:
            return False
        return relative in _lockfile_workflows(lock)
    return False


def _lockfile_workflows(lock: Path) -> set[str]:
    try:
        data = parse_yaml(lock.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, YAMLError):
        return set()
    if not isinstance(data, dict):
        return set()
    workflows = data.get("workflows")
    if not isinstance(workflows, dict):
        return set()
    return {str(key).replace("\\", "/") for key in workflows}
