# Questions people ask

## Does a finding mean the repository was compromised?

No. A finding means the YAML matches a pattern. `GHA-PIN-001` means the ref is a tag or a branch, not that the current commit is malicious. `GHA-PERM-001` means the file does not set `permissions:`. An organization default may already be read-only. The finding asks for the choice to be written down.

## Does this tool run my workflows?

No. It reads files on disk. It does not need a GitHub token, and it does not start a runner.

## Why is a full SHA of the malicious changed-files commit quiet?

`GHA-PIN-001` checks the shape of the ref. Forty hex characters is a full SHA, which is what GitHub documents as a pin. The tool does not compare that SHA to an advisory. `samples/limits/changed-files-sha.yml` is the example. The tag form, `tj-actions/changed-files@v45.0.7`, is the case the tool catches.

## Why did my custom action not get an "unused scope" finding?

Unknown actions make the job's confidence `partial`. Partial jobs do not produce `GHA-PERM-003`, `GHA-PERM-004`, or `GHA-PERM-005`. A missing `permissions:` block and `write-all` are still reported. `actions/github-script` is always partial, because the script can call any API.

## Can I silence one finding?

Yes. Put a comment on the finding's line or the line above it. The reason is required, at least 8 characters, and it has to contain a letter.

```yaml
- uses: actions/checkout@v4 # gha-permission-audit: suppress GHA-PIN-001 reason=internal mirror moves this tag only after review
```

A comment that names the tool but does not match that form is `GHA-SUP-001`, and it does not suppress the underlying finding. `GHA-SUP-001` cannot be suppressed. There is no wildcard and no file-level comment.

## Related open-source tools

actionlint (MIT), zizmor (MIT) and OpenSSF Scorecard (Apache-2.0) also look at GitHub Actions workflows. This project is not affiliated with them.

## Is the public scan a list of vulnerable projects?

No. `validation/corpus.lock` is the list of repository names and commit SHAs that were read, so the count can be repeated. `validation/public-aggregate.json` is counts only. A pin finding in that total is "this `uses:` line is a tag or a branch", which is common. It is not a claim that the project was attacked.

## Do I need to publish this repository to run it?

No. `python -m pip install -e ".[dev]"` from a checkout is enough. The CI badge points at `vivekasokan-sec/gha-permission-audit` for the day it is published. Until then the badge does not have a workflow run to show.

## What does the lab name mean?

The shell user is `viveka`. The prompt on the analysis workstation is `viveka@viveka-lab:~$`. `VIVEKA-WEB` is the plain HTTP server that hosts the synthetic workflow. `VIVEKA-CL1` is the client: it downloads that file and runs the audit, and it does not serve HTTP. Its prompt is `viveka@VIVEKA-CL1:~$`. `viveka.lab` is the Docker network name. It is not an Active Directory domain. No domain controller was built.
