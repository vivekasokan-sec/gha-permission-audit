# What is a self-hosted runner?

## In one minute

GitHub-hosted runners are virtual machines GitHub throws away after the job. A self-hosted runner is a machine you keep and register with GitHub. The workflow asks for it with `runs-on: self-hosted`, or with `self-hosted` plus other labels.

## A small example

This job runs on your machine when anyone opens a pull request:

```yaml
on: pull_request
jobs:
  build:
    runs-on: [self-hosted, linux]
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
```

That is `GHA-RUN-001`. The same label on `push` to your own branch is not that finding, because the person who can push already has access to the repository.

## Why it matters

A pull request can contain the workflow's commands and the code those commands run. On a GitHub-hosted runner the blast radius is a fresh VM. On a self-hosted runner the same commands can read files, tokens, and neighboring jobs that live on that machine. Use GitHub-hosted runners for pull requests from people who cannot push to the repository. A runner that does not use the literal label `self-hosted` is not detected.
