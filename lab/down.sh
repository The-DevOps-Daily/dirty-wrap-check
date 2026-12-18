#!/usr/bin/env bash
# Destroy the lab droplet and its firewall.
set -euo pipefail
ID=$(doctl compute droplet list --format ID,Name --no-header | awk '$2=="dirtywrap-lab-1"{print $1}')
[ -n "$ID" ] && doctl compute droplet delete -f "$ID"
FW=$(doctl compute firewall list --format ID,Name --no-header | awk '$2=="dirtywrap-lab-fw"{print $1}')
[ -n "$FW" ] && doctl compute firewall delete -f "$FW"
doctl compute droplet list --format Name --no-header | grep -c '^dirtywrap-lab-' || true
