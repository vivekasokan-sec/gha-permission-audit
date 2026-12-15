# What is a SARIF file?

## In one minute

SARIF is a JSON format for static-analysis results. The name is the Static Analysis Results Interchange Format. GitHub code scanning can display a SARIF file. This tool writes SARIF 2.1.0. The text report and the SARIF report describe the same findings.

## A small example

```bash
gha-permission-audit --format sarif --output results.sarif samples/labelled/vulnerable/changed-files-tag.yml
```

Expected output is empty stdout. Open `results.sarif` and look for:

- `"version": "2.1.0"`
- a `results` array
- `ruleId` `GHA-PIN-001` for the changed-files tag fixture

Critical and high are SARIF `error`. Medium is `warning`. Low and note are `note`. Suggestions are under `runs[0].properties.suggestions`. `--no-suggestions` drops them from the report. The rules still use them internally.

`results.sarif` is listed in `.gitignore` so a local report is not committed by accident.

## Why it matters

A text report is easy to read in a terminal. A SARIF file is easy to load into a dashboard that already understands one schema. The schema URL this tool writes is `https://json.schemastore.org/sarif-2.1.0.json`. Uploading the file to GitHub is a separate step you do in your own workflow. This tool does not upload it.
