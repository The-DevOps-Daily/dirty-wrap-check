#!/usr/bin/env bash
# Which everyday programs load the tls module on a stock Ubuntu 24.04 host?
# Run as root on the lab host: bash lab/what-loads-tls.sh
# For each candidate: unload tls, run it, report whether tls came back and
# which process asked for it (kernel tracepoint module:module_request).
set -u
T=/sys/kernel/tracing
echo "stamp: what-loads-tls.sh=$(sha256sum "$0" | cut -c1-12) date=$(date -u +%FT%TZ) kernel=$(uname -r)"
# this clears the system-wide trace buffer; old settings are put back at the end
EV_ORIG=$(cut -c1 $T/events/module/module_request/enable)  # reads "1*" when a trigger is set
ON_ORIG=$(cat $T/tracing_on)
echo 1 > $T/events/module/module_request/enable
echo 1 > $T/tracing_on

try() {
  modprobe -r bonding 2>/dev/null; modprobe -r tls 2>/dev/null
  if lsmod | grep -qw '^tls'; then echo "$*: could not unload tls first, skipped"; return; fi
  echo > $T/trace
  timeout 120 "$@" >/dev/null 2>&1
  local rc=$?
  local who
  who=$(grep 'module_request: tcp-ulp-tls' $T/trace | awk '{print $1}' | sort -u | tr '\n' ' ')
  printf '%-58s exit=%-3s tls_loaded=%s requested_by=%s\n' "$*" "$rc" \
    "$(lsmod | grep -qw '^tls' && echo yes || echo no)" "${who:--}"
}

try curl -sS -o /dev/null https://www.kernel.org
try apt-get update
try pro status
try python3 -c "import urllib.request; urllib.request.urlopen('https://www.kernel.org')"
try runuser -u alice -- python3 -c "import urllib.request; urllib.request.urlopen('https://www.kernel.org')"
try systemctl start ua-timer.service
try systemctl start apt-news.service
try systemctl start esm-cache.service
try systemctl start motd-news.service
echo "timers:"; systemctl list-timers --all --no-pager | grep -E 'ua-timer|apt-news|esm-cache|motd-news' | awk '{print "  " $(NF-1), $NF}'
modprobe -r tls 2>/dev/null
echo "$EV_ORIG" > $T/events/module/module_request/enable
echo "$ON_ORIG" > $T/tracing_on
