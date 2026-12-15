#!/bin/sh
# This VM's legacy iptables FORWARD policy is DROP, and it only accepts the
# default docker0 bridge. The viveka.lab bridge is a different subnet.
# Accept forwarding inside that subnet so the workstation and VIVEKA-CL1
# can fetch from VIVEKA-WEB. The rule is a no-op when it is already present.
set -eu
if ! command -v iptables-legacy >/dev/null 2>&1; then
  exit 0
fi
subnet=$(sudo docker network inspect viveka.lab --format '{{(index .IPAM.Config 0).Subnet}}')
if sudo iptables-legacy -C DOCKER-FORWARD -s "$subnet" -d "$subnet" -j ACCEPT 2>/dev/null; then
  exit 0
fi
sudo iptables-legacy -I DOCKER-FORWARD 1 -s "$subnet" -d "$subnet" -j ACCEPT
