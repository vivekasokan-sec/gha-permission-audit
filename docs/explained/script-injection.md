# What is script injection?

## In one minute

A `run:` step is a shell script. `${{ }}` is replaced by GitHub before the shell starts. If the replaced text comes from a pull request title, body, or branch name, the author of that text can break out of the quotes and run their own command.

## A small example

This is the case GitHub documents. The title is untrusted:

```yaml
- run: echo "${{ github.event.pull_request.title }}"
```

A title that closes the quote and adds another command becomes part of the script. That is `GHA-INJ-001`.

Passing the value through the environment is the fix GitHub documents. The shell then sees data, not script:

```yaml
- env:
    TITLE: ${{ github.event.pull_request.title }}
  run: echo "$TITLE"
```

That form is not a finding.

## Why it matters

The script runs on the runner, inside the job, with that job's token. Injection is how a pull request title becomes a command. The checker treats contexts that end in `body`, `default_branch`, `email`, `head_ref`, `label`, `message`, `name`, `page_name`, `ref`, or `title` as untrusted when they are under `github.event`, and it includes `github.head_ref`. `github.ref_name` on `push` is not flagged (`push-ref-name.yml`). Bracket syntax such as `github.event['pull_request']['title']` is not detected (`bracket-context.yml`).

`contains`, `startsWith`, `endsWith`, and comparisons return booleans and are not findings. A composite action that puts `${{ inputs.* }}` directly in `run:` is `GHA-INJ-002`. Put the input in `env:` instead.
