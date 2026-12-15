# What is a permissions block?

## In one minute

Every GitHub Actions job gets a token called `GITHUB_TOKEN`. The `permissions:` key in the workflow says what that token is allowed to do. `contents: read` can read the repository. `contents: write` can push to it. If the file never sets `permissions:`, GitHub uses a default, and that default can be broad.

## A small example

```yaml
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - run: python -m pytest
```

This job can check out the code and run tests. It cannot push a commit.

A job-level map replaces the workflow map. This job does not inherit `contents: write` from above, because the job names its own map:

```yaml
permissions:
  contents: write
jobs:
  test:
    permissions:
      contents: read
    runs-on: ubuntu-latest
    steps:
      - run: python -m pytest
```

`permissions: write-all` means every write scope, including `id-token`. `read-all` does not grant `id-token`.

## Why it matters

A test job that still holds `contents: write` can be turned into a push to the default branch if a later step runs untrusted code. Reviewers cannot see an organization setting by reading the file. An explicit block makes the choice reviewable. This tool's permission rules are `GHA-PERM-001` through `GHA-PERM-005` and `GHA-PERM-009`.

The suggestion is a starting block, not an edit the tool applies. When a step is an action the catalog does not know, the suggestion is marked incomplete and the extra-write findings are held back. See [how it works](how-it-works.md).
