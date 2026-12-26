# Changelog

## Unreleased

## 0.1.2 - 2026-12-26

- Updated the development dependencies `ruff` to 0.17.8 and `mypy` to 2.5.0.

- Docs and licence notices.

## 0.1.1 - 2026-12-15

- Reproduce the March 2025 `tj-actions/changed-files` tag pattern (`v45.0.7`, CVE-2025-30066) as a labelled fixture. A full SHA of the malicious commit stays a documented miss.
- Scan workflow files from 50 public repositories at pinned commits. Publish counts only.
- SHA-pin this repository's own workflows, set `persist-credentials: false`, and add CodeQL, OpenSSF Scorecard, Dependabot, and a tag-only release workflow that builds a CycloneDX SBOM and requests build provenance.
- Pin the dev pytest floor above PYSEC-2026-1845 (CVE-2025-71176). The installed pin remains pytest 9.2.0.
- Add `make verify`, a three-machine lab (`viveka-lab`, `VIVEKA-WEB`, `VIVEKA-CL1`), and the docs under `docs/`. The HTTP server is the only machine that listens. The client downloads the planted workflow and scans it.
- Split the tag-only release workflow so the job that can mint an OIDC token only downloads artifacts and attests them. Pin CodeQL to v4.39.7. Add Docker to Dependabot. Scorecard no longer runs on pull requests.

## 0.1.0 - 2026-12-15

Initial release.

- Static checks for GITHUB_TOKEN permissions, unpinned actions, untrusted checkout on privileged events, script injection, secret exposure, self-hosted runners, and cache-mode.
- Least-privilege permission suggestion per job, from the steps in that job.
- Text, JSON, and SARIF 2.1.0 output.
- Inline suppression that requires a reason.
- `score` command for a labelled sample manifest.
