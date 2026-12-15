# How the audit works

This page is the longer version of the [README](../../README.md). The tool reads workflow and composite-action YAML. It does not run the jobs.

## In one minute

GitHub gives each job a `GITHUB_TOKEN`. The `permissions:` map in the file decides what that token can do. A job-level map replaces the workflow map. Anything the job does not name becomes `none`. This tool suggests the scopes it can justify from the steps, and it reports extras when it is sure.

## A small example

```yaml
permissions:
  contents: write
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - run: python -m pytest
```

The workflow grants `contents: write`. The job does not set its own map, so it inherits that write. The steps only check out the repo and run tests. The tool reports `GHA-PERM-003` and suggests `contents: read`.

If the job sets `permissions: contents: read`, that job map replaces the workflow map. The write on the workflow does not leak into the job.

## Why it matters

A test job copied from a release workflow often keeps a write token. The token can push to the repository if a later step is tricked into running untrusted code. Putting the decision in the file makes the review visible. An organization default can already be read-only. The tool still asks for an explicit block (`GHA-PERM-001`) so the file does not depend on a setting the reviewer cannot see. Suppress that finding if you intend to keep the default.

## What "complete" means

For each job the tool builds scopes from two places:

- A catalog of actions whose README or GitHub docs name a `GITHUB_TOKEN` scope. Examples: `contents: write` on `actions/stale` only when `delete-branch` is true; `id-token: write` on `aws-actions/configure-aws-credentials` only when `role-to-assume` is set; no `contents` scope for `actions/checkout` when `token` or `ssh-key` is set.
- A short read of `run:`. `git push` and `gh release` justify `contents: write`. `gh pr create` justifies `pull-requests: write`. `pytest`, `npm test`, and `make` do not. Those commands can shell out to `git push`. Treating them as unknown would hide the common bug, a test job with a write token, so that miss is accepted and listed under limits.

If every step is in that set, confidence is `complete` and an extra write scope is a finding. If any step is an unknown action, a local or container action, a reusable workflow, or a command the heuristic does not classify, confidence is `partial` and the extra-write findings are suppressed. A missing `permissions:` block and `write-all` are still reported. The suggestion is printed either way, marked incomplete when the job is partial.

`actions/github-script` is always partial. The script can call any API. Injection inside `script:` is still reported.

`write-all` is every write scope, including `id-token`. `read-all` is not. `id-token` and `copilot-requests` have no read level, so `read-all` does not grant them. `vulnerability-alerts` is read under both `read-all` and `write-all`.

The catalog was read against public docs on 2026-12-15. An action that is not listed is unknown on purpose.

## What this does not do

It does not execute a step, call the GitHub API, resolve a tag, or prove that a commit SHA exists. A full 40-character SHA is the pin GitHub documents. It is not a guarantee that you picked the commit you think you picked. See [pinning](pinning.md).

It does not syntax-lint workflows, shellcheck them, or typecheck expressions. It does not look up a vulnerability database, detect typosquats, or check `persist-credentials`. It does not score a whole repository. There is no autofix. A wrong suggestion on a partial job is worse than no edit.

Names of other open-source tools that also read workflow files are in the [README](../../README.md). This page does not describe how they behave.

## Framework ids

Ids on the findings were checked on 2026-12-15. Permissions map to CWE-250 and OWASP CI/CD CICD-SEC-2. Unpinned actions map to CWE-494, CWE-829, CICD-SEC-9, and ATT&CK T1195.001. Untrusted checkout, injection, self-hosted runners, and cache writes map to CWE-829 or CWE-94, CICD-SEC-4, and T1677. Secrets in the script map to CWE-532 and CICD-SEC-6. Secret exposure to a privileged job maps to CWE-200. CWE-269 is not used: its page marks mapping to it as discouraged.

## Severity notes

- `GHA-PERM-005` is high for `actions`, `attestations`, `copilot-requests`, `deployments`, `packages`, `pages`, and `security-events`.
- `GHA-CHK-001` drops to high when the job also requires `head.repo.full_name == github.repository`, or compares `head.repo.fork` to false. `fork == true` does not lower it.
- `GHA-SEC-001` and `GHA-SEC-004` are high on `pull_request_target`, `workflow_run`, or `issue_comment`.
- `GHA-RUN-001` drops to medium with `--repo-visibility private`.
- `GHA-SEC-002` is not also `GHA-SEC-001`. The implicit `GITHUB_TOKEN` on a privileged checkout is `GHA-CHK-001`, not `GHA-SEC-003`.

A workflow dependency lockfile (`.github/workflows/actions.lock`) waives `GHA-PIN-001` for step actions in a workflow the lockfile lists. It does not waive reusable workflows. `jobs.<id>.uses` is still pinned in the file, or it is a finding. If the lockfile cannot be parsed, pinning is not waived. The waiver checks that the workflow key is present. It does not compare each `uses:` line to a lock entry. That comparison is on the [roadmap](../../ROADMAP.md).
