#!/usr/bin/env bash
# Runs every probe case on one throwaway Ubuntu host with Docker and k3s.
# Run as root on the lab host from the repo folder: bash lab/run-matrix.sh
# Needs: gcc, docker, k3s, an unprivileged user "alice", busybox:1.37 pulled.
# It loads and unloads the tls and bonding modules and writes to
# /etc/modprobe.d/dirtywrap-test.conf, so never run it on a real server.
set -u
cd "$(dirname "$0")/.."
BIN=/opt/dw/probe
K="k3s kubectl"
IMG=busybox:1.37

echo "stamp: probe.c=$(sha256sum probe.c | cut -c1-12) run-matrix.sh=$(sha256sum lab/run-matrix.sh | cut -c1-12) date=$(date -u +%FT%TZ)"
echo "kernel: $(uname -r) | $(grep PRETTY_NAME /etc/os-release | cut -d'"' -f2)"
echo "docker: $(docker version --format '{{.Server.Version}}') | $(k3s --version | head -1)"
echo "apparmor_restrict_unprivileged_userns=$(sysctl -n kernel.apparmor_restrict_unprivileged_userns)"
echo "kernel config: $(grep -E '^CONFIG_TLS=' /boot/config-$(uname -r))"

# put the sysctls back and remove the test modprobe file on any exit
AA_ORIG=$(sysctl -n kernel.apparmor_restrict_unprivileged_userns)
UNS_ORIG=$(sysctl -n user.max_user_namespaces)
[ -e /etc/modprobe.d/dirtywrap-test.conf ] && { echo "refusing: /etc/modprobe.d/dirtywrap-test.conf exists"; exit 2; }
cleanup() {
  sysctl -qw kernel.apparmor_restrict_unprivileged_userns=$AA_ORIG user.max_user_namespaces=$UNS_ORIG
  rm -f /etc/modprobe.d/dirtywrap-test.conf
}
trap cleanup EXIT

mkdir -p /opt/dw
rm -f $BIN
gcc -O2 -static -o $BIN probe.c || { echo "build failed"; exit 2; }
chmod 755 /opt/dw $BIN

state() { # unloaded | loaded; aborts the run if the requested state is not reached
  modprobe -r bonding 2>/dev/null; modprobe -r tls 2>/dev/null
  [ "$1" = loaded ] && modprobe tls
  local now; now=$(lsmod | grep -qw '^tls' && echo loaded || echo unloaded)
  echo "## tls module: $1 ($([ $now = loaded ] && echo present || echo absent) in lsmod)"
  [ "$now" = "$1" ] || { echo "STATE MISMATCH: wanted $1, got $now"; exit 2; }
}
run() { echo "[$1]\$ ${*:2}"; "${@:2}" 2>&1; echo "exit=$?"; }

pod() { # name seccomp(RuntimeDefault|Unconfined|none) runAsUser mode
  local sc=""
  [ "$2" != none ] && sc="\"seccompProfile\":{\"type\":\"$2\"},"
  $K delete pod "$1" --ignore-not-found --wait >/dev/null 2>&1
  $K run "$1" --image=$IMG --restart=Never --overrides="{
    \"spec\":{\"securityContext\":{$sc\"runAsUser\":$3},
    \"volumes\":[{\"name\":\"dw\",\"hostPath\":{\"path\":\"/opt/dw\"}}],
    \"containers\":[{\"name\":\"p\",\"image\":\"$IMG\",\"command\":[\"/dw/probe\",\"$4\"],
    \"volumeMounts\":[{\"name\":\"dw\",\"mountPath\":\"/dw\"}]}]}}" >/dev/null
  # the probe exits 1 when refused, so the pod ends Failed: wait for either phase
  local phase=""
  for _ in $(seq 1 90); do
    phase=$($K get pod "$1" -o jsonpath='{.status.phase}' 2>/dev/null)
    case "$phase" in Succeeded|Failed) break ;; esac
    sleep 1
  done
  case "$phase" in Succeeded|Failed) ;; *) echo "POD DID NOT FINISH: $1 phase=$phase"; exit 2 ;; esac
  echo "[k3s pod seccomp=$2 runAsUser=$3]\$ /dw/probe $4"
  $K logs "$1"
  echo "phase=$($K get pod "$1" -o jsonpath='{.status.phase}')"
  $K delete pod "$1" --wait=false >/dev/null 2>&1
}

matrix() {
  local t=$1
  state $t; run "host root" $BIN ulp
  state $t; run "host alice" runuser -u alice -- $BIN ulp
  state $t; run "host alice" runuser -u alice -- $BIN bond
  state $t; sysctl -qw kernel.apparmor_restrict_unprivileged_userns=0
  run "host alice, apparmor userns restriction off" runuser -u alice -- $BIN bond
  sysctl -qw kernel.apparmor_restrict_unprivileged_userns=$AA_ORIG
  state $t; run "docker default, root" docker run --rm -v /opt/dw:/dw:ro $IMG /dw/probe ulp
  state $t; run "docker default, root" docker run --rm -v /opt/dw:/dw:ro $IMG /dw/probe bond
  state $t; run "docker default, uid 1000" docker run --rm -u 1000 -v /opt/dw:/dw:ro $IMG /dw/probe ulp
  state $t; run "docker default, uid 1000" docker run --rm -u 1000 -v /opt/dw:/dw:ro $IMG /dw/probe bond
  state $t; run "docker seccomp=unconfined, root" docker run --rm --security-opt seccomp=unconfined -v /opt/dw:/dw:ro $IMG /dw/probe ulp
  state $t; run "docker seccomp=unconfined, root" docker run --rm --security-opt seccomp=unconfined -v /opt/dw:/dw:ro $IMG /dw/probe bond
  state $t; run "docker seccomp=unconfined, uid 1000" docker run --rm --security-opt seccomp=unconfined -u 1000 -v /opt/dw:/dw:ro $IMG /dw/probe ulp
  state $t; run "docker seccomp=unconfined, uid 1000" docker run --rm --security-opt seccomp=unconfined -u 1000 -v /opt/dw:/dw:ro $IMG /dw/probe bond
  state $t; run "docker default + NET_ADMIN, root" docker run --rm --cap-add NET_ADMIN -v /opt/dw:/dw:ro $IMG /dw/probe ulp
  for sc in RuntimeDefault Unconfined none; do
    for u in 0 1000; do
      for m in ulp bond; do
        state $t; pod "dw-$(echo $sc | tr A-Z a-z)-$u-$m" $sc $u $m
      done
    done
  done
}

echo; echo "################ 1. no mitigation, tls not loaded"
matrix unloaded
echo; echo "################ 2. no mitigation, tls already loaded"
matrix loaded

echo; echo "################ 2b. no mitigation, tls not loaded, user namespaces limited to 0"
state unloaded
old=$(sysctl -n user.max_user_namespaces)
sysctl -qw kernel.apparmor_restrict_unprivileged_userns=0 user.max_user_namespaces=0
run "host alice, max_user_namespaces=0" runuser -u alice -- $BIN bond
run "docker seccomp=unconfined, root, max_user_namespaces=0" docker run --rm --security-opt seccomp=unconfined -v /opt/dw:/dw:ro $IMG /dw/probe bond
sysctl -qw kernel.apparmor_restrict_unprivileged_userns=$AA_ORIG user.max_user_namespaces=$old

echo; echo "################ 3. mitigation: install tls /bin/false"
echo "install tls /bin/false" > /etc/modprobe.d/dirtywrap-test.conf
state unloaded
run "host root" modprobe tls
run "host root" modprobe bonding
run "host root" $BIN ulp
sysctl -qw kernel.apparmor_restrict_unprivileged_userns=0
run "host alice, apparmor userns restriction off" runuser -u alice -- $BIN bond
sysctl -qw kernel.apparmor_restrict_unprivileged_userns=$AA_ORIG
run "host root" timeout 60 pro status --format json
echo "(pro status output above; tls in lsmod after it: $(lsmod | grep -qw '^tls' && echo yes || echo no))"
run "host root" python3 -c "import urllib.request; print(urllib.request.urlopen('https://www.kernel.org').status)"
echo "## mitigation file present, but tls was loaded before it (the blocking only stops loading)"
rm /etc/modprobe.d/dirtywrap-test.conf; modprobe tls
echo "install tls /bin/false" > /etc/modprobe.d/dirtywrap-test.conf
run "host alice" runuser -u alice -- $BIN ulp
run "docker default, uid 1000" docker run --rm -u 1000 -v /opt/dw:/dw:ro $IMG /dw/probe ulp
run "host root" modprobe -r bonding tls
run "host alice" runuser -u alice -- $BIN ulp
run "docker default, uid 1000" docker run --rm -u 1000 -v /opt/dw:/dw:ro $IMG /dw/probe ulp

echo; echo "################ 4. Red Hat variant: install tls /bin/true + blacklist tls"
printf 'install tls /bin/true\nblacklist tls\n' > /etc/modprobe.d/dirtywrap-test.conf
state unloaded
run "host root" modprobe tls
run "host root" $BIN ulp
run "host root" modprobe bonding
echo "(tls in lsmod after modprobe bonding: $(lsmod | grep -qw '^tls' && echo yes || echo no), bonding: $(lsmod | grep -qw '^bonding' && echo yes || echo no))"

rm -f /etc/modprobe.d/dirtywrap-test.conf
modprobe -r bonding tls 2>/dev/null
echo; echo "done $(date -u +%FT%TZ)"
