#!/usr/bin/env bash
# Run as root on the lab droplet: compiler, Docker, k3s, an unprivileged user.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq gcc libc6-dev docker.io >/dev/null
id alice >/dev/null 2>&1 || useradd -m -s /bin/bash alice
docker pull -q busybox:1.37
curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="--disable traefik --disable servicelb --disable metrics-server" sh -
until k3s kubectl get nodes 2>/dev/null | grep -q " Ready"; do sleep 3; done
