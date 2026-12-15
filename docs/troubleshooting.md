# Troubleshooting

## `gha-permission-audit: command not found`

The console script is installed with the package. From a checkout:

```bash
python -m pip install -e ".[dev]"
python -m gha_permission_audit --version
```

Expected output: `gha-permission-audit 0.1.1`

If the command is still missing, the install went into a different interpreter than the one on your `PATH`. Run it as `python -m gha_permission_audit` with the same `python` you used for pip.

## Exit code 2

The path does not exist, or no file under it was a workflow or a composite action. A directory that contains `.github/workflows` is scanned there. Otherwise the top-level `*.yml` and `*.yaml` are scanned. `action.yml` is picked up anywhere under the path that is not `samples`, `tests`, `.venv`, `node_modules`, or a build cache. Passing `samples/labelled` still scans it, because `samples` is ignored only as a child of the path you named.

```bash
gha-permission-audit samples/labelled/vulnerable/changed-files-tag.yml --fail-on none
```

Expected output is the `GHA-PIN-001` line in the README, and the exit code is 0 because of `--fail-on none`.

## The tool prints `no findings` and I expected a hit

1. Confirm the file is the one you think it is. `gha-permission-audit path/to/file.yml --fail-on none`
2. A full 40-character SHA is not `GHA-PIN-001`. See [pinning](explained/pinning.md).
3. An unknown action suppresses the extra-write rules. The suggestion still prints when suggestions are on.
4. A valid suppression comment removes the finding. `GHA-SUP-001` means the comment is malformed and the original finding should still be there.

## `make` says `python: No such file or directory`

The Makefile runs `python3`. Override it with `make PYTHON=python verify` if your interpreter has another name.

## `make verify` says the public counts drifted

`validation/public-aggregate.json` is the saved count. `python scripts/scan_public_corpus.py --check` downloads the same commits from `validation/corpus.lock` and compares. A drift means the tool's output changed, or a workflow file at that commit could not be fetched. The check does not advance the pins to a newer `HEAD`. To record a new measurement, run `python scripts/scan_public_corpus.py` and read the new counts before you commit them.

The cache is `/tmp/gha-permission-audit-corpus`. Delete a repository directory there if a fetch stopped halfway and left a bad tree.

## The lab can resolve `viveka-web` but the download times out

`make lab` starts `VIVEKA-WEB` with `python -m http.server`. The workstation and `VIVEKA-CL1` then download `http://viveka-web:8080/changed-files-tag.yml`.

On this VM the download failed with `URLError` errno 110 (timeout) even though the name resolved and the server was listening inside its own container. The cause was iptables. This host uses the legacy iptables backend as well as nftables. The legacy `FORWARD` policy is `DROP`, and the `DOCKER-FORWARD` chain accepts traffic from the default `docker0` bridge only. The lab bridge `viveka.lab` is a different interface, so packets between the containers were dropped. The nftables Docker rules did not override that drop.

`make lab` runs `lab/allow-icc.sh`, which inserts one rule:

```bash
sudo iptables-legacy -I DOCKER-FORWARD 1 -s <viveka.lab subnet> -d <viveka.lab subnet> -j ACCEPT
```

The script reads the subnet from `docker network inspect viveka.lab`. On this run the subnet was `172.18.0.0/16`. The script does not change the `FORWARD` policy, and it exits 0 when `iptables-legacy` is not installed. Do not flush the other Docker chains. After the rule is present, the same download returns the YAML file and the audit prints `GHA-PIN-001`.

## Docker Hub returns 429

The lab image is pinned to a digest on the public ECR mirror of the official Python image:

`public.ecr.aws/docker/library/python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`

`make lab` uses that reference. You do not need a Docker Hub pull for the lab.

## `sudo docker compose` is an unknown command

Install Compose v2 (`docker-compose-v2` on Ubuntu) so `docker compose version` prints a version. The lab was built with Compose 2.40.3.

`make lab` can print `Docker Compose is configured to build using Bake, but buildx isn't installed`. The build continues with the default Docker driver. That warning is not a failed build.

## The SARIF file is empty or missing

`--output` writes the file. Stdout stays empty for `--format sarif`. If you also pass a path that produces no findings, `results` is an empty array and the file is still valid SARIF. Check `"version": "2.1.0"`.

## Tests fail on the README score

`tests/test_readme.py` requires the README to contain the exact output of `gha-permission-audit score samples/labelled`. After a fixture change, run that command and replace the block in the README. Do not round the rates. They are printed with three decimal places.
