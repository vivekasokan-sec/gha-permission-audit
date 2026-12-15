# Rebuild the test lab

This is the lab named in the [README](../README.md). It is three containers on a Docker network. It is not an Active Directory domain.

To validate this tool, Vivek A built a 3-machine lab: an analysis workstation (`viveka-lab`), a plain HTTP server (`VIVEKA-WEB`), and a client (`VIVEKA-CL1`). The HTTP server hosts one synthetic workflow that pins `tj-actions/changed-files` to the tag `v45.0.7`. The workstation and the client each download that file and scan it. The client does not listen for connections.

```mermaid
flowchart LR
  lab["viveka-lab\nuser viveka\nruns the audit"]
  web["viveka-web\nhostname VIVEKA-WEB\nHTTP only"]
  cl1["viveka-cl1\nhostname VIVEKA-CL1\nuser viveka"]
  lab -->|"GET /changed-files-tag.yml"| web
  cl1 -->|"GET /changed-files-tag.yml"| web
```

## What you need

Docker Engine with Compose v2. This run used Engine 29.1.3 and Compose 2.40.3. The image is pinned by digest. Docker Hub returned HTTP 429, so the pin is the public ECR copy of the official library image:

`public.ecr.aws/docker/library/python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`

Inside that image: Debian GNU/Linux 13 (trixie), Python 3.12.16. The workstation and the client are built from that base and then install `gha-permission-audit` 0.1.1. `VIVEKA-WEB` stays the stock image so it only serves files.

## Steps

1. From the repository root, build and start the three containers, then run the three scans.

```bash
make lab
```

Expected output includes `Container viveka-web Started`, `Container viveka-cl1 Started`, and `Container viveka-lab Started`. After that, three scans each print one `GHA-PIN-001` line:

- `planted/web/changed-files-tag.yml` on the workstation (the file is bind-mounted from the host, so this scan does not use the network)
- `/tmp/from-web.yml` on the workstation, after it downloads `http://viveka-web:8080/changed-files-tag.yml`
- `/tmp/from-web.yml` on the client, after the client downloads the same URL

`make lab` exits 0 only if each of those scans finds the high pin finding and exits 1. If a download hangs, see [troubleshooting](troubleshooting.md).

2. On a host whose legacy iptables `FORWARD` policy is `DROP`, `make lab` also runs `lab/allow-icc.sh`. That script inserts one accept rule for the `viveka.lab` subnet to itself. It does not change the policy, and it does nothing if `iptables-legacy` is not installed. This VM needed that rule. A host where container-to-container traffic already works keeps the rule as a duplicate no-op once it is present.

3. Open a shell on the workstation.

```bash
sudo docker compose -f lab/compose.yaml exec -it viveka-lab bash -i
```

Expected prompt:

```text
viveka@viveka-lab:~$
```

4. Scan the bind-mounted copy.

```bash
gha-permission-audit planted/web/changed-files-tag.yml --fail-on none
```

Expected output contains:

```text
planted/web/changed-files-tag.yml:12:9: high: GHA-PIN-001: tj-actions/changed-files@v45.0.7 is pinned to a branch or tag.
```

5. Download the same file from the HTTP server and scan that copy.

```bash
python -c "import urllib.request; urllib.request.urlretrieve('http://viveka-web:8080/changed-files-tag.yml', '/tmp/from-web.yml')"
gha-permission-audit /tmp/from-web.yml --fail-on none
```

The first command prints nothing when the download works. The second command's expected output contains `/tmp/from-web.yml:12:9: high: GHA-PIN-001`.

6. Leave the workstation and repeat the download on the client. The client has the same tool and the same user. It does not run a web server.

```bash
exit
sudo docker compose -f lab/compose.yaml exec -it viveka-cl1 bash -i
```

Expected prompt:

```text
viveka@VIVEKA-CL1:~$
```

```bash
python -c "import urllib.request; urllib.request.urlretrieve('http://viveka-web:8080/changed-files-tag.yml', '/tmp/from-web.yml')"
gha-permission-audit /tmp/from-web.yml --fail-on none
```

Expected output contains `/tmp/from-web.yml:12:9: high: GHA-PIN-001`.

## Machines that were actually started

| Name in the write-up | Container | Hostname command | Account | Role |
| --- | --- | --- | --- | --- |
| viveka-lab | `viveka-lab` | `viveka-lab` | `viveka` (uid 1000) | Runs `gha-permission-audit` 0.1.1. Downloads from `VIVEKA-WEB`. |
| VIVEKA-WEB | `viveka-web` | `VIVEKA-WEB` | `root` | `python -m http.server` of `lab/planted/web/`. Plain HTTP. |
| VIVEKA-CL1 | `viveka-cl1` | `VIVEKA-CL1` | `viveka` (uid 1000) | Client. Downloads from `VIVEKA-WEB` and runs the same audit. It does not listen. |

`VIVEKA-WEB` uses the stock image's root account because that image is only there to serve the planted YAML. The shell prompt in the demo is the workstation user `viveka`. No `viveka.admin` account was created. No domain controller, certificate authority, file-transfer server, or database server was built.

The Docker network is named `viveka.lab`. On this run its subnet was `172.18.0.0/16`. That name is a bridge name, not a Windows DNS domain.

Stop the lab with `sudo docker compose -f lab/compose.yaml down`. That removes the containers. It does not delete the planted file in `lab/planted/web/`.
