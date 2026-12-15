# Security

gha-permission-audit reads workflow files and reports privilege and supply-chain risks. Run it only on systems and code you own or are explicitly authorized to assess. It does not execute workflow scripts and it does not need a GitHub token.

This repository's own workflows pin third-party actions to full commit SHAs, set `permissions: contents: read` unless a job needs a narrower extra scope, and set `persist-credentials: false` on checkout. Dependabot is configured for GitHub Actions, pip, and Docker. The release workflow runs only on tags. Its build job has `contents: read`, installs, builds, and uploads the distributions and a CycloneDX SBOM. A separate attest job downloads those artifacts and requests Sigstore build provenance. That job does not install packages or build. Do not run the release workflow by hand to test a change.

This repository is not published. After it is published, report a vulnerability through GitHub private vulnerability reporting. Do not open a public issue for a security report.

There is no security contact address in this file. Do not send findings to an address you guessed.
