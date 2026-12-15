# What is a pin?

## In one minute

A `uses:` line names an action and a version. The version can be a branch (`@main`), a tag (`@v45.0.7`), or a full commit SHA (40 hex characters). A branch or a tag can be moved to a different commit. A full SHA names one commit.

## A small example

This is the pattern from the March 2025 `tj-actions/changed-files` incident. The tag can move:

```yaml
- uses: tj-actions/changed-files@v45.0.7
```

This names one commit. The tool does not flag it:

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
```

The comment after the SHA is for humans. GitHub ignores it. A container image is pinned with `docker://image@sha256:` and 64 hex characters, not with a tag such as `:latest`.

## Why it matters

On 14–15 March 2025, tags `v1` through `v45.0.7` of `tj-actions/changed-files` were pointed at a malicious commit (CVE-2025-30066). Workflows that named the tag started running that commit. A line that already contained the full SHA of a commit you had reviewed would not have followed the moved tag.

`GHA-PIN-001` reports a branch, a tag, a short SHA, or a missing ref. It does not report a full 40-character SHA. That is why `samples/limits/changed-files-sha.yml` is quiet even though its SHA is the malicious commit from the advisory: the tool does not consult a vulnerability database. You still have to check that the SHA is the commit you meant.

GitHub also documents a workflow dependency lockfile at `.github/workflows/actions.lock`. If that file lists the workflow, this tool does not apply `GHA-PIN-001` to step actions in that workflow. Reusable workflows (`jobs.<id>.uses`) are still pinned in the file. The lockfile check looks for the workflow key. It does not yet compare each entry to the `uses:` line.

A local `./` path is the workflow's own commit and is not flagged.
