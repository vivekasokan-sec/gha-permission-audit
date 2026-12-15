# Contributing

Bugs and rule changes are welcome. Keep the tool defensive: a fixture shows the vulnerable configuration, it does not carry an exploit payload. Echoing a pull request title is the pattern GitHub documents. Do not add a fixture that exfiltrates a secret or that is meant to be run.

## Adding a rule

1. Give it an id of the form `GHA-AREA-000` and a default severity.
2. Write the rationale and the fix from GitHub's current docs, or mark the check as a heuristic in the rule text. Do not invent a workflow key.
3. If you cite CWE, OWASP CI/CD Top 10, or ATT&CK, open the current public page and use that id. If the page marks the mapping as discouraged, do not use it.
4. Add a clean file and a vulnerable file under `samples/labelled/` and set the expected counts in `samples/labelled/manifest.json`.
5. If the rule has a deliberate miss, add a file under `samples/limits/` and a test that the finding stays absent. Name that file in the README.
6. Run `python -m pytest` and `python -m gha_permission_audit score samples/labelled`. Put the new score output in the README if it changed.

## Development

Python 3.11 or newer.

```bash
python -m pip install -e ".[dev]"
python -m ruff check .
python -m ruff format --check .
python -m mypy
python -m pytest
```

`make ci` runs those checks and then audits `.github/workflows` and `examples`. `make verify` also repeats the public-workflow count and the three-machine lab in [docs/lab-setup.md](docs/lab-setup.md). The lab shell user is `viveka`.

Dependencies are pinned in `pyproject.toml`. Change a pin on purpose, not by letting a resolver float.

The author of this project is Vivek Asokan.
