# gha-permission-audit

[![CI](https://github.com/vivekasokan-sec/gha-permission-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/vivekasokan-sec/gha-permission-audit/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/vivekasokan-sec/gha-permission-audit/blob/main/LICENSE)

Reads GitHub Actions workflow files and reports the token [permissions](docs/explained/permissions.md) and [pin](docs/explained/pinning.md) settings you can change in the file.

Authorized use: only run this tool against systems and code you own or are explicitly authorized to assess.

## The problem

In March 2025, tags on `tj-actions/changed-files` through `v45.0.7` were moved to a malicious commit. That supply-chain incident is [CVE-2025-30066](https://nvd.nist.gov/vuln/detail/CVE-2025-30066) ([GHSA-mrrh-fwg8-r2c3](https://github.com/advisories/GHSA-mrrh-fwg8-r2c3), [CISA alert, 18 March 2025](https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-tj-actionschanged-files-cve-2025-30066-and-reviewdogaction)). A workflow line such as `uses: tj-actions/changed-files@v45.0.7` follows the tag, so the code can change without an edit to the workflow file. This tool reads the YAML and reports that kind of pin. It does not run the workflow, and it does not look up a list of known-bad commits. [How the checks are chosen](docs/explained/how-it-works.md).

## Why it matters now

On 26 March 2026 GitHub published its [2026 Actions security roadmap](https://blog.github.com/news-insights/product-news/whats-coming-to-our-github-actions-2026-security-roadmap/), and on 28 October 2026 it made [workflow dependency lockfiles generally available](https://blog.github.com/changelog/2026-10-28-github-actions-workflow-lockfiles-are-generally-available/). Pinning is now a platform feature as well as a practice you can check in the file before a job runs.

The March 2025 incident is the case this repository reproduces locally: a tag that moved, and a full commit SHA of that same commit which this tool does not flag. References are in [Problem background](#problem-background).

## The gap

A syntax check answers whether the workflow file is valid. A repository score answers a broader posture question. Neither of those is the same question as which token scopes these steps use, and which `uses:` lines can move.

## Where this fits

This tool complements those checks with a different question. It reads the files you point it at, reports unpinned actions, risky [`pull_request_target`](docs/explained/pull-request-target.md) checkouts, and [script injection](docs/explained/script-injection.md), and suggests the permissions block each job needs from its steps. It does not run workflows or call the GitHub API. A control that watches the runner while a job runs covers what a static read cannot see.

## Findings

These numbers are the measured run in [VALIDATION.md](VALIDATION.md). `samples/labelled/` is a set of workflows written for these rules. A detection rate of 1.000 means every expected finding was present. A clean-file false-positive rate of 0.000 means no clean file produced a finding. It does not mean a random workflow will be quiet.

Adding the incident tag fixture changed the counts from 59 files / 38 expected findings to 60 files / 39 expected findings. The two rates stayed 1.000 and 0.000.

```bash
gha-permission-audit score samples/labelled
```

```text
definitions:
  detection_rate = detected / expected
  expected = sum of minimum counts in manifest.json
  detected = matching findings, capped at each minimum
  clean_file_false_positive_rate = clean files with any finding / clean files
  unexpected_findings = findings with a rule that was not expected, plus extras above a minimum
labelled_files: 60
clean_files: 24
vulnerable_files: 36
expected: 39
detected: 39
detection_rate: 1.000
clean_files_with_findings: 0
clean_file_false_positive_rate: 0.000
unexpected_findings: 0
```

A separate check read workflow files from 50 public repositories at pinned commits. Counts only. No repository is named as vulnerable. `validation/corpus.lock` is the list of coordinates so the count can be repeated. It is not a list of vulnerable projects. `make verify` repeats the check.

```text
public_repos: 50
public_workflow_files: 743
public_pin_findings: 911
public_pin_misses: 0
public_pin_false_positives: 0
```

To validate this tool, Vivek A built a 3-machine lab: an analysis workstation (`viveka-lab`, shell user `viveka`), a plain HTTP server (`VIVEKA-WEB`), and a client (`VIVEKA-CL1`). Each of the three scans reported one `GHA-PIN-001`. Rebuild it with [docs/lab-setup.md](docs/lab-setup.md).

The same finding, saved from the synthetic tag file:

```text
samples/labelled/vulnerable/changed-files-tag.yml:12:9: high: GHA-PIN-001: tj-actions/changed-files@v45.0.7 is pinned to a branch or tag. Tags and branches can move. Pin a full 40-character commit SHA. Onboarding this workflow to .github/workflows/actions.lock is the alternative GitHub documents for step actions.
  fix: Pin the ref to a full commit SHA, pin the image to a sha256 digest, or onboard the workflow to .github/workflows/actions.lock.
```

![Lab terminal on viveka-lab](docs/demo/viveka-lab.svg)

The text file is [docs/sample-output/changed-files.txt](docs/sample-output/changed-files.txt). The recording is [docs/demo/viveka-lab.cast](docs/demo/viveka-lab.cast).

| ID | Default | What it reports |
| --- | --- | --- |
| GHA-PERM-001 | high | No `permissions` key on the job or the workflow. |
| GHA-PERM-002 | high | `permissions: write-all`. |
| GHA-PERM-003 | high | `contents: write` and no recognized step pushes or publishes. |
| GHA-PERM-004 | high | `id-token: write` and no recognized OIDC consumer. |
| GHA-PERM-005 | medium | Another write scope the steps do not use. |
| GHA-PERM-009 | low | Unknown scope or an illegal level. |
| GHA-PIN-001 | high | `uses:` is not a full 40-character commit SHA, or a container is not a `sha256` digest. |
| GHA-CHK-001 | critical | A privileged event checks out untrusted code and a later step runs it. |
| GHA-CHK-002 | medium | The same checkout, with no step that runs the workspace. |
| GHA-CHK-003 | high | `allow-unsafe-pr-checkout: true`. |
| GHA-CHK-004 | medium | `workflow_run` downloads an artifact from the triggering run. |
| GHA-INJ-001 | high | An untrusted `${{ }}` context inside `run:` or `github-script`. |
| GHA-INJ-002 | medium | A composite action puts `${{ inputs.* }}` directly in `run:`. |
| GHA-SEC-001 | medium | `secrets.*` or `github.token` inside `run:`. |
| GHA-SEC-002 | critical | `toJSON(secrets)`. |
| GHA-SEC-003 | critical | A secret is in scope while untrusted code is checked out. |
| GHA-SEC-004 | medium | `secrets: inherit`. |
| GHA-RUN-001 | high | A [`self-hosted`](docs/explained/self-hosted-runners.md) label on an untrusted trigger. |
| GHA-CACHE-001 | high | `cache-mode: write` on a low-trust trigger. |
| GHA-SUP-001 | low | A malformed suppression comment. |
| GHA-PARSE-001 | high | The selected file is not valid YAML. |

When a severity moves, the note is in [docs/explained/how-it-works.md](docs/explained/how-it-works.md).

## Quick start

Python 3.11 or newer. The package is not on PyPI. Install it from a checkout of this repository. More questions: [docs/faq.md](docs/faq.md). When a command fails: [docs/troubleshooting.md](docs/troubleshooting.md).

1. Check the interpreter.

```bash
python3 --version
```

Expected output starts with `Python 3.11` or a newer `Python 3.` line. The labelled score above was produced with Python 3.12.3.

2. Install the tool and the checker used by the tests.

```bash
python3 -m pip install -e ".[dev]"
```

Expected output ends with a line that contains `Successfully installed gha-permission-audit-0.1.1`.

3. From the repository root, scan the synthetic workflow that uses the moving tag from the incident above. `--fail-on none` keeps the exit code at 0 so you can read the finding.

```bash
gha-permission-audit samples/labelled/vulnerable/changed-files-tag.yml --fail-on none
```

Expected output:

```text
samples/labelled/vulnerable/changed-files-tag.yml:12:9: high: GHA-PIN-001: tj-actions/changed-files@v45.0.7 is pinned to a branch or tag. Tags and branches can move. Pin a full 40-character commit SHA. Onboarding this workflow to .github/workflows/actions.lock is the alternative GitHub documents for step actions.
  fix: Pin the ref to a full commit SHA, pin the image to a sha256 digest, or onboard the workflow to .github/workflows/actions.lock.
```

4. Run the same file with the default threshold. The text is the same two lines. The exit status is 1 because the default `--fail-on` value is `high`.

```bash
gha-permission-audit samples/labelled/vulnerable/changed-files-tag.yml
echo $?
```

Expected last line: `1`.

Each finding is one line: `file:line:column: severity: RULE-ID: what is wrong`. The next indented line is a fix you apply by hand. There is no automatic edit. Exit code 0 means nothing at or above the threshold. Exit code 1 means at least one such finding. Exit code 2 means the path does not exist, or nothing scanned was a workflow or action.

5. Write a [SARIF file](docs/explained/sarif.md) as well.

```bash
gha-permission-audit --format sarif --output results.sarif samples/labelled/vulnerable/changed-files-tag.yml
```

Expected output is no text on stdout. `results.sarif` is JSON whose `"version"` is `"2.1.0"`. `results.sarif` is gitignored.

## Problem background

- CVE-2025-30066, tj-actions/changed-files compromise, March 2025. https://nvd.nist.gov/vuln/detail/CVE-2025-30066
- GitHub advisory GHSA-mrrh-fwg8-r2c3. https://github.com/advisories/GHSA-mrrh-fwg8-r2c3
- CISA alert, 18 Mar 2025. https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-tj-actionschanged-files-cve-2025-30066-and-reviewdogaction
- GitHub Docs, "Secure use reference" for Actions. https://docs.github.com/en/actions/reference/security/secure-use
- Koishybayev et al., "Characterizing the Security of GitHub CI Workflows", USENIX Security 2022. https://www.usenix.org/conference/usenixsecurity22/presentation/koishybayev

## Our approach

Reads the workflow files you point it at and reports permission and pinning settings that widen a token's reach, with the file and line to change, as text or SARIF. The rules and fixtures are original.

## Third-party components and data

- ruamel.yaml, MIT (runtime dependency). See [NOTICE](NOTICE) and [THIRD_PARTY.md](THIRD_PARTY.md).

## Related open-source tools

actionlint (MIT), zizmor (MIT) and OpenSSF Scorecard (Apache-2.0) also look at GitHub Actions workflows. This project is not affiliated with them.

Product and project names are trademarks of their owners. They are used only to say what this tool reads, writes or relates to. This project is not affiliated with or endorsed by them.

## Known limits

These misses are deliberate. The files live in `samples/limits/` so the miss stays a miss.

- `opaque-script-contents-write.yml`. `./release.sh` plus `contents: write` does not report GHA-PERM-003.
- `unknown-oidc-action.yml`. A custom action pinned to a SHA with `id-token: write` does not report GHA-PERM-004.
- `reusable-contents-write.yml`. The callee's steps are not in this file.
- `github-script-contents-write.yml`. `actions/github-script` keeps the job partial.
- `push-ref-name.yml`. `github.ref_name` on `push` is not GHA-INJ-001.
- `bracket-context.yml`. `github.event['pull_request']['title']` is not detected.
- `changed-files-sha.yml`. A full SHA of the malicious `changed-files` commit is not GHA-PIN-001. A full SHA satisfies the pin rule. The tool does not know that this particular SHA was malicious.

Also not detected: a self-hosted runner that does not use the label `self-hosted`; whether a lockfile entry matches the `uses:` line; whether a SHA is the commit you think it is; JavaScript inside an action; a missing scope (the suggestion shows it, under-privilege is not a finding); `persist-credentials: false`.

Built with AI assistance; designed, reviewed and validated by Vivek Asokan, security researcher and red teamer.

Apache-2.0. Copyright 2026 Vivek Asokan.

[Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Roadmap](ROADMAP.md) · [Citation](CITATION.cff)
