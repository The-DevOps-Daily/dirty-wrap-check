#!/usr/bin/env bash
# Create the lab droplet: Ubuntu 24.04, SSH only from your IP (cloud firewall
# attached by droplet ID plus a host nftables default drop from cloud-init).
# Usage: SSH_KEY_ID=<doctl ssh key id> bash lab/up.sh
set -euo pipefail
cd "$(dirname "$0")"
MY_IP=$(curl -s -4 https://ifconfig.me)
sed "s/MY_IP/$MY_IP/" cloud-init.yaml > /tmp/dirtywrap-cloud-init.yaml
ID=$(doctl compute droplet create dirtywrap-lab-1 --region fra1 --size s-2vcpu-4gb \
  --image ubuntu-24-04-x64 --ssh-keys "$SSH_KEY_ID" \
  --user-data-file /tmp/dirtywrap-cloud-init.yaml --wait --format ID --no-header)
doctl compute firewall create --name dirtywrap-lab-fw --droplet-ids "$ID" \
  --inbound-rules "protocol:tcp,ports:22,address:$MY_IP/32" \
  --outbound-rules "protocol:tcp,ports:all,address:0.0.0.0/0 protocol:udp,ports:all,address:0.0.0.0/0 protocol:icmp,address:0.0.0.0/0" >/dev/null
IP=$(doctl compute droplet get "$ID" --format PublicIPv4 --no-header)
echo "droplet $ID at $IP"
sleep 30
for p in 80 6443 10250; do
  if timeout 6 bash -c "</dev/tcp/$IP/$p" 2>/dev/null; then echo "port $p OPEN from outside, stop"; exit 1; fi
done
echo "ports 80, 6443, 10250 closed from outside"
