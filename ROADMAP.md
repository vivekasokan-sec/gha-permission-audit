# Roadmap

The next three versions, in order. None of this is in 0.1.1.

## 0.2.0

Compare each `uses:` line with the matching entry in `.github/workflows/actions.lock`. Version 0.1.1 only checks that the workflow key is present.

## 0.3.0

Detect bracket and `format()` injection, including `github.event['pull_request']['title']`, which `samples/limits/bracket-context.yml` documents as out of scope. Add catalog entries for more actions whose docs name a token scope.

## 0.4.0

Flag self-hosted runners that use a custom label, behind an explicit allow list the user passes in. Version 0.1.1 only matches the literal label `self-hosted`.
