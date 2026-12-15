# Validation

Date: 2026-12-15. Tool version: 0.1.1.

## Test lab

To validate this tool, Vivek A built a 3-machine lab: an analysis workstation (`viveka-lab`), a plain HTTP server (`VIVEKA-WEB`), and a client (`VIVEKA-CL1`). The HTTP server holds `changed-files-tag.yml`. The workstation and the client each download that file and scan it. The client does not serve files. Each scan reported one `GHA-PIN-001` and no other finding.

| Name | Container | Hostname | OS and image | Account | What was planted |
| --- | --- | --- | --- | --- | --- |
| viveka-lab | `viveka-lab` | `viveka-lab` | Debian GNU/Linux 13 (trixie), Python 3.12.16, image built from `public.ecr.aws/docker/library/python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | `viveka` | `gha-permission-audit` 0.1.1, plus a bind mount of the planted YAML |
| VIVEKA-WEB | `viveka-web` | `VIVEKA-WEB` | Same base image and digest, stock (no tool installed) | `root` (http.server) | `lab/planted/web/changed-files-tag.yml` (`tj-actions/changed-files@v45.0.7`) |
| VIVEKA-CL1 | `viveka-cl1` | `VIVEKA-CL1` | Same built image as `viveka-lab` | `viveka` | Nothing planted on disk. It downloads the YAML from `VIVEKA-WEB` at run time. |

No domain controller was built. `viveka.lab` is the Docker bridge these three containers joined. On this run the subnet was `172.18.0.0/16`.

```mermaid
flowchart LR
  lab["viveka-lab"]
  web["VIVEKA-WEB"]
  cl1["VIVEKA-CL1"]
  lab -->|"HTTP GET planted workflow"| web
  cl1 -->|"HTTP GET planted workflow"| web
```

Rebuild steps and the expected command output are in [docs/lab-setup.md](docs/lab-setup.md).

## Environment

| Piece | Version |
| --- | --- |
| Host Python, used for the labelled score and the public scan | 3.12.3 |
| git | 2.43.0 |
| gha-permission-audit | 0.1.1 |
| Docker Engine | 29.1.3 |
| Docker Compose | 2.40.3 |
| Lab containers | Debian 13 (trixie), Python 3.12.16 |

Docker Hub answered the first pull with HTTP 429. The digest above is the manifest that `docker pull` reported for the public ECR mirror of `library/python:3.12-slim`, and it is the digest the containers ran.

## Scenarios

### 1. Labelled corpus

```bash
gha-permission-audit score samples/labelled
```

| | |
| --- | --- |
| labelled_files | 60 |
| clean_files | 24 |
| vulnerable_files | 36 |
| expected | 39 |
| detected | 39 |
| detection_rate | 1.000 |
| clean_file_false_positive_rate | 0.000 |
| unexpected_findings | 0 |

The incident tag fixture is one of those 60 files (`vulnerable/changed-files-tag.yml`, one expected `GHA-PIN-001`). Before that file was added the corpus was 59 files, 35 vulnerable, 38 expected and detected. The two rates did not change.

### 2. Moving tag from CVE-2025-30066

```bash
gha-permission-audit samples/labelled/vulnerable/changed-files-tag.yml --fail-on none
```

Detection: one high `GHA-PIN-001` at line 12 for `tj-actions/changed-files@v45.0.7`. Misses: 0. False positives: 0.

The public advisories are [GHSA-mrrh-fwg8-r2c3](https://github.com/advisories/GHSA-mrrh-fwg8-r2c3), [CVE-2025-30066](https://nvd.nist.gov/vuln/detail/CVE-2025-30066), and the [CISA alert of 18 March 2025](https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-tj-actionschanged-files-cve-2025-30066-and-reviewdogaction). The fixture uses the tag. It does not contain the payload from the advisory.

### 3. Full SHA of the commit named in that advisory

```bash
gha-permission-audit samples/limits/changed-files-sha.yml --fail-on none
```

Output: `no findings`. This is an intentional miss. `GHA-PIN-001` treats 40 hex characters as a pin. The tool does not compare a SHA to a vulnerability list, so `tj-actions/changed-files@0e58ed8671d6b60d0890c21b07f8835ace038e67` is quiet. The file is `samples/limits/changed-files-sha.yml` and it is not part of the labelled score.

### 4. Public workflow files at pinned commits

```bash
python scripts/scan_public_corpus.py
```

The repeat command is `python scripts/scan_public_corpus.py --check`. It fetches the commits in `validation/corpus.lock` (sparse checkout of `.github/workflows` only) and compares counts with `validation/public-aggregate.json`. Workflow files are not committed. The lock file is the dataset coordinates. It is not a list of vulnerable projects.

A separate counter, not the auditor's `is_pinned` helper, decided a ref was pinned only when the text after `@` was 40 hex characters, or a `docker://` image contained `@sha256:` and 64 hex characters. A step action in a workflow listed by `.github/workflows/actions.lock` was counted as waived, which is the rule the tool implements. An unpinned, non-waived `uses:` with no `GHA-PIN-001` on that line is a miss. A `GHA-PIN-001` whose `uses:` is a full SHA or a digest is a false positive.

| | |
| --- | --- |
```text
public_repos: 50
public_workflow_files: 743
public_pin_findings: 911
public_pin_misses: 0
public_pin_false_positives: 0
```

| public_repos | 50 |
| public_workflow_files | 743 |
| public_pin_uses | 4723 |
| public_pin_full_sha | 3400 |
| public_pin_unpinned | 911 |
| public_pin_waived_by_lockfile | 412 |
| public_pin_findings | 911 |
| public_pin_misses | 0 |
| public_pin_false_positives | 0 |
| public_findings_total | 1161 |

Ref shapes, with no repository names:

| Shape | Count |
| --- | --- |
| full-sha | 3397 |
| tag-like | 1019 |
| missing-ref | 204 |
| name | 98 |
| docker-digest | 3 |
| docker-tag | 2 |

`public_pin_full_sha` is 3400 because that column includes the 3 docker digests. The 412 lockfile waivers are unpinned step actions the rule accepts. 1019 + 204 + 98 + 2 = 1323 unpinned refs, minus 412 waivers, is 911, which matches the pin findings.

Other rule ids in the same scan, still counts only. These were not hand-labelled, so they are not a false-positive rate. A `GHA-PERM-001` means the file has no `permissions:` key. An organization default can already be read-only.

| Rule | Findings |
| --- | --- |
| GHA-PERM-001 | 170 |
| GHA-PERM-004 | 1 |
| GHA-PERM-005 | 4 |
| GHA-PERM-009 | 1 |
| GHA-PIN-001 | 911 |
| GHA-CHK-001 | 2 |
| GHA-CHK-004 | 13 |
| GHA-SEC-001 | 17 |
| GHA-SEC-004 | 41 |
| GHA-RUN-001 | 1 |

Candidates with no `.github/workflows` tree were skipped. The first 50 that had one were kept, in the order of `validation/repos.txt`. Composite `action.yml` files outside that directory were not scanned.

### 5. Lab replay of the tag fixture

```bash
make lab
```

On this run, after the containers were up:

```text
planted/web/changed-files-tag.yml:12:9: high: GHA-PIN-001
/tmp/from-web.yml:12:9: high: GHA-PIN-001
/tmp/from-web.yml:12:9: high: GHA-PIN-001
```

The first line is the workstation reading the bind-mounted file. The second is the workstation's download from `http://viveka-web:8080/changed-files-tag.yml`. The third is the same download and scan on `VIVEKA-CL1`. Each command printed one finding and the fix line, and nothing else.

## What was missed, and why

- A full SHA is not a moving tag. Scenario 3 is the miss for the malicious commit. Closing it would mean keeping a vulnerability database, which this version does not do.
- The six older limit files are still misses: `opaque-script-contents-write.yml`, `unknown-oidc-action.yml`, `push-ref-name.yml`, `reusable-contents-write.yml`, `github-script-contents-write.yml`, `bracket-context.yml`. The reasons are in the README.
- The public scan's permission, checkout, secret, and runner counts were not reviewed file by file. Only the pin rule has a miss and false-positive count on that set, and both were 0.

## Results

| Scenario | Command | Detections | Misses | False positives |
| --- | --- | --- | --- | --- |
| Labelled corpus | `gha-permission-audit score samples/labelled` | 39 of 39 | 0 unexpected | 0 of 24 clean files |
| CVE-2025-30066 tag | `gha-permission-audit samples/labelled/vulnerable/changed-files-tag.yml --fail-on none` | 1 `GHA-PIN-001` | 0 | 0 |
| Advisory SHA | `gha-permission-audit samples/limits/changed-files-sha.yml --fail-on none` | 0 | 1 intentional | 0 |
| 50 public repos | `python scripts/scan_public_corpus.py --check` | 911 pin findings | 0 pin misses | 0 pin false positives |
| 3-machine lab | `make lab` | 3 `GHA-PIN-001` (one per copy) | 0 | 0 |
