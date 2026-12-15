---
name: False positive
about: A finding fired on a workflow that is safe for a reason the tool missed
title: "[false positive] "
---

## Rule id

For example `GHA-PERM-003`.

## The workflow snippet

Paste the job, not the whole repository. Remove secrets and tokens.

## Why the finding is wrong

Name the step that needs the scope, or the reason the pattern is safe. A tag pin is not a false positive by itself. `GHA-PIN-001` is the moving-ref check.
