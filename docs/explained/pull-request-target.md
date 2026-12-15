# What is pull_request_target?

## In one minute

`pull_request` and `pull_request_target` both run when someone opens a pull request. They do not get the same token.

- `pull_request` from a fork is the event GitHub documents as read-only and secret-free. A normal test workflow on that event is not flagged for checkout.
- `pull_request_target` runs in the base repository. It keeps secrets and a token that can write. It checks out the base branch unless the file then asks for the pull request head.

The dangerous pattern is `pull_request_target` plus a checkout of the untrusted head plus a step that runs that code.

## A small example

```yaml
on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: ./build.sh
```

The checkout fetches the contributor's commit. `./build.sh` then runs it, with the privileged token still available. That is `GHA-CHK-001`.

Checking the head out and not running it is `GHA-CHK-002` (medium). `allow-unsafe-pr-checkout: true` is `GHA-CHK-003` by itself.

A guard such as `github.event.pull_request.head.repo.full_name == github.repository` narrows `GHA-CHK-001` from critical to high. It does not make the pattern safe.

## Why it matters

Anyone who can open a pull request can otherwise execute code in a job that holds secrets. GitHub's write-up of this class of bug is called a "pwn request". Prefer `pull_request` for untrusted code. If a privileged workflow must read the head, do not execute it.

The same family of rules covers `workflow_run` and `issue_comment` when the file checks out or downloads untrusted artifacts (`GHA-CHK-004`).
