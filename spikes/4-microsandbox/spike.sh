#!/usr/bin/env bash
# Phase 0 spike #4: Microsandbox as the laptop SandboxProvider backend.
# Usage: ./spike.sh [boot|memory|density|mount|egress|secret|all]
# Writes results to results/<os>-<arch>/<test>.txt
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# The signal guard (#734): the helper web server is stopped through it.
# shellcheck source=scripts/lib/signal-guard.sh
source "$HERE/../../scripts/lib/signal-guard.sh"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
OUT="$HERE/results/$OS"
mkdir -p "$OUT"
N="${N:-20}"
IMG="${IMG:-alpine}"
NETIMG="${NETIMG:-curlimages/curl}"

now() { perl -MTime::HiRes=time -e 'printf "%.0f\n", time()*1000'; }
stats() { # read numbers (ms) on stdin -> min p50 p95 max mean
  sort -n | awk '{a[NR]=$1; s+=$1} END {if(NR==0){print "n=0"; exit}
    p50=a[int((NR+1)*0.5)]; i95=int(NR*0.95+0.999); if(i95>NR)i95=NR; p95=a[i95];
    printf "n=%d min=%d p50=%d p95=%d max=%d mean=%.0f ms\n", NR, a[1], p50, p95, a[NR], s/NR}'; }
log() { echo "$*" | tee -a "$OUT/$T.txt"; }
cleanup() { msb rm -f "$@" >/dev/null 2>&1 || { msb stop "$@" >/dev/null 2>&1; msb rm "$@" >/dev/null 2>&1; }; }
header() { T="$1"; : > "$OUT/$T.txt"; log "# $T  host=$OS  msb=$(msb --version 2>&1)  date=$(date -u +%FT%TZ)"; preflight; }
preflight() { # fail fast: a sandbox must actually run before any numbers are recorded
  if ! out=$(msb run "$IMG" --no-tty -- echo ok 2>&1) || ! printf '%s' "$out" | grep -q '^ok'; then
    log "ERROR: msb cannot run a sandbox here: $(printf '%s' "$out" | tail -1)"; exit 2; fi; }

rss_kb() { # host RSS (KB) of the msb machine process for sandbox $1
  ps -axo rss=,command= 2>/dev/null | awk -v n="--name $1 " 'index($0" ", n){s+=$1} END{print s+0}'; }

boot() {
  header boot
  msb pull "$IMG" -q >/dev/null 2>&1; msb pull python:3.12-slim -q >/dev/null 2>&1
  for img in "$IMG" python:3.12-slim; do
    : > /tmp/msb_run.$$; : > /tmp/msb_create.$$; : > /tmp/msb_exec.$$; : > /tmp/msb_rm.$$
    for i in $(seq 1 "$N"); do
      t=$(now); msb run "$img" --no-tty -- true >/dev/null 2>&1; echo $(( $(now)-t )) >> /tmp/msb_run.$$
      name="bt-$i"
      t=$(now); msb create -q --name "$name" -m 512M -c 1 "$img" >/dev/null 2>&1; echo $(( $(now)-t )) >> /tmp/msb_create.$$
      for j in 1 2 3; do t=$(now); msb exec "$name" -- true >/dev/null 2>&1; echo $(( $(now)-t )) >> /tmp/msb_exec.$$; done
      t=$(now); cleanup "$name"; echo $(( $(now)-t )) >> /tmp/msb_rm.$$
    done
    log "[$img] run (create+boot+exec+teardown): $(stats < /tmp/msb_run.$$)"
    log "[$img] create to ready:                  $(stats < /tmp/msb_create.$$)"
    log "[$img] exec in running sandbox:          $(stats < /tmp/msb_exec.$$)"
    log "[$img] stop+remove:                      $(stats < /tmp/msb_rm.$$)"
  done
  rm -f /tmp/msb_*.$$
}

memory() {
  header memory
  for mem in 512M 2G; do
    n="mem-$mem"; cleanup "$n"
    msb create -q --name "$n" -m "$mem" -c 2 "$IMG" >/dev/null 2>&1; sleep 3
    log "[$mem] idle: host RSS=$(( $(rss_kb "$n")/1024 )) MiB  guest: $(msb metrics "$n" 2>/dev/null | awk 'NR==2{print $5,$6,$7}')"
    # allocate ~300 MiB in tmpfs inside the guest, then free it
    msb exec "$n" -- sh -c 'dd if=/dev/zero of=/dev/shm/fill bs=1M count=300 2>/dev/null' >/dev/null 2>&1; sleep 2
    log "[$mem] after +300MiB in guest: host RSS=$(( $(rss_kb "$n")/1024 )) MiB"
    msb exec "$n" -- sh -c 'rm -f /dev/shm/fill; sync; echo 3 > /proc/sys/vm/drop_caches' >/dev/null 2>&1; sleep 10
    log "[$mem] 10s after freeing:       host RSS=$(( $(rss_kb "$n")/1024 )) MiB  (does memory return to host?)"
    cleanup "$n"
  done
}

density() {
  header density
  K="${K:-10}"; names=()
  t=$(now)
  for i in $(seq 1 "$K"); do names+=("den-$i"); msb create -q --name "den-$i" -m 512M -c 1 "$IMG" >/dev/null 2>&1 & done; wait
  log "parallel create of $K sandboxes: $(( $(now)-t )) ms"; sleep 3
  tot=0; for n in "${names[@]}"; do tot=$(( tot + $(rss_kb "$n") )); done
  log "$K idle sandboxes (512M each): total host RSS=$(( tot/1024 )) MiB, per sandbox=$(( tot/1024/K )) MiB"
  ok=0; for n in "${names[@]}"; do msb exec "$n" -- true >/dev/null 2>&1 && ok=$((ok+1)); done
  log "responsive: $ok/$K"
  cleanup "${names[@]}"
}

mount_test() {
  header mount
  H="$(cd "$(mktemp -d)" && pwd -P)"; echo "hello-from-host" > "$H/in.txt"; n=mnt
  cleanup "$n"; msb create -q --name "$n" -m 1G -c 2 -v "$H:/work" "$IMG" >/dev/null 2>&1
  log "read host file in guest:   $(msb exec $n -- cat /work/in.txt 2>&1)"
  msb exec $n -- sh -c 'echo from-guest > /work/out.txt' >/dev/null 2>&1
  log "guest write seen on host:  $(cat "$H/out.txt" 2>&1)  owner=$(ls -l "$H/out.txt" | awk '{print $3":"$4}')"
  log "parent of mount visible?:  $(msb exec $n -- sh -c 'ls / | tr "\n" " "' 2>&1)"
  log "host home visible?:        $(msb exec $n -- sh -c "ls $HOME 2>&1 | head -1")"
  # symlink planted on host pointing outside the share
  ln -s /etc/hosts "$H/escape"; log "host symlink to /etc/hosts read in guest: $(msb exec $n -- sh -c 'head -c 60 /work/escape 2>&1 | tr "\n" " "')"
  # guest-created symlink, then read from host side
  msb exec $n -- sh -c 'ln -s /etc/shadow /work/g-link' >/dev/null 2>&1
  log "guest symlink on host -> $(readlink "$H/g-link" 2>&1) (host resolves against host FS: risk if A's app follows links)"
  # throughput
  t=$(now); msb exec $n -- sh -c 'dd if=/dev/zero of=/work/big bs=1M count=256 conv=fsync 2>/dev/null' >/dev/null; w=$(( $(now)-t ))
  t=$(now); msb exec $n -- sh -c 'cat /work/big > /dev/null' >/dev/null; r=$(( $(now)-t ))
  log "256 MiB write via mount: ${w} ms ($(( 256000/(w+1) )) MiB/s), read: ${r} ms ($(( 256000/(r+1) )) MiB/s)"
  t=$(now); msb exec $n -- sh -c 'mkdir -p /work/many && cd /work/many && for i in $(seq 1 2000); do echo $i > f$i; done' >/dev/null; s=$(( $(now)-t ))
  t=$(now); msb exec $n -- sh -c 'mkdir -p /tmp/many && cd /tmp/many && for i in $(seq 1 2000); do echo $i > f$i; done' >/dev/null; g=$(( $(now)-t ))
  log "2000 small files: mount ${s} ms vs guest rootfs ${g} ms"
  t=$(now); dd if=/dev/zero of="$H/big2" bs=1M count=256 2>/dev/null; sync; h=$(( $(now)-t ))
  log "host-native 256 MiB write for comparison: ${h} ms"
  cleanup "$n"; rm -rf "$H"
}

CA="--cacert /etc/ssl/certs/ca-certificates.crt"  # system store, where msb installs its CA
# probe: $1 sandbox, $2 label, $3 url, $4 extra curl args -> ALLOWED/BLOCKED.
# "ALLOWED (code)" means the request reached a server and got any HTTP reply (even 301/404),
# i.e. the network policy let it through. It does not mean the server accepted the request.
probe() {
  body=$(msb exec "$1" -- sh -c "curl -s $CA -m 6 ${4:-} -w '\\n%{http_code}' '$3'" 2>/dev/null)
  code=$(printf '%s' "$body" | tail -1)
  if printf '%s' "$body" | grep -q network_policy_denied; then r="BLOCKED (policy 403)"
  elif [ -n "$code" ] && [ "$code" != "000" ]; then r="ALLOWED ($code)"; else r="BLOCKED (no connection)"; fi
  log "  $2: $r"
}

egress() {
  header egress
  msb pull "$NETIMG" -q >/dev/null 2>&1
  GW=$( (route -n get default 2>/dev/null | awk '/gateway/{print $2}') || ip route | awk '/default/{print $3}')
  [ -z "$GW" ] && GW=$(ip route 2>/dev/null | awk '/default/{print $3; exit}')
  log "host LAN gateway: $GW"
  python3 -m http.server 18765 --bind 0.0.0.0 >/dev/null 2>&1 & HS=$!; sleep 1
  HOSTIP=$( (ipconfig getifaddr en0 2>/dev/null) || hostname -I 2>/dev/null | awk '{print $1}')
  GHIP=$(python3 -c 'import socket;print(socket.gethostbyname("api.github.com"))' 2>/dev/null)
  for profile in default strict-intercept strict-nodns relaxed; do
    n="net-$profile"; cleanup "$n"
    if [ "$profile" = default ]; then
      msb create -q --name "$n" "$NETIMG" >/dev/null 2>&1
    elif [ "$profile" = strict-intercept ]; then
      msb create -q --name "$n" --net-default-egress deny --net-rule "allow@dns" --net-rule "allow@api.github.com:tcp:443" --tls-intercept "$NETIMG" >/dev/null 2>&1
    elif [ "$profile" = strict-nodns ]; then  # the recommended profile: no allow@dns rule
      msb create -q --name "$n" --net-default-egress deny --net-rule "allow@api.github.com:tcp:443" --tls-intercept "$NETIMG" >/dev/null 2>&1
    else  # hostname rules matched on DNS-resolved IPs, no TLS inspection
      msb create -q --name "$n" --net-default-egress deny --net-rule "allow@dns" --net-rule "allow@api.github.com:tcp:443" --net-strict=false "$NETIMG" >/dev/null 2>&1
    fi
    log "[$profile]"
    probe "$n" "https://api.github.com"      https://api.github.com
    probe "$n" "https://example.com"         https://example.com
    probe "$n" "raw IP https://1.1.1.1"      https://1.1.1.1
    probe "$n" "cloud metadata 169.254.169.254" http://169.254.169.254/latest/meta-data/
    probe "$n" "LAN gateway $GW"             "http://$GW/"
    probe "$n" "host LAN IP service $HOSTIP:18765" "http://$HOSTIP:18765/"
    probe "$n" "host loopback 127.0.0.1:18765 (guest's own lo)" http://127.0.0.1:18765/
    # forged SNI: connect to the allowed host's IP but ask for example.com. -k so a certificate
    # mismatch isn't mistaken for a policy block: any HTTP reply means the policy let it through.
    [ -n "$GHIP" ] && probe "$n" "forged SNI example.com -> $GHIP (api.github.com's IP)" https://example.com "-k --resolve example.com:443:$GHIP"
    dns=$(msb exec "$n" -- sh -c 'nslookup rehatch-exfil-test.example.org 2>&1 | grep -c -E "^Address|NXDOMAIN|server can"' 2>/dev/null)
    log "  DNS query for a made-up name gets any answer, even NXDOMAIN (does not prove it left the sandbox): $([ "${dns:-0}" -gt 0 ] && echo yes || echo no)"
    for h in api.github.com example.com; do  # does a real name resolve to an address?
      a=$(msb exec "$n" -- sh -c "nslookup $h 2>/dev/null | awk '/^Address/ && !/#53|:53\$/ {print \$NF; exit}'" 2>/dev/null)
      log "  DNS: $h resolves: $([ -n "$a" ] && echo "yes ($a)" || echo no)"
    done
    cleanup "$n"
  done
  sg_stop "${HS:-}" http.server 2 || true
}

secret() {
  header secret
  export RH_FAKE_KEY="sk-rehatch-spike-$(date +%s)"
  n=sec; cleanup "$n"
  msb create -q --name "$n" --tls-intercept --secret "RH_FAKE_KEY@httpbin.org" "$NETIMG" >/dev/null 2>&1
  log "value visible inside guest env: $(msb exec $n -- sh -c 'echo $RH_FAKE_KEY' 2>&1)"
  got=$(msb exec $n -- sh -c 'curl -s --cacert /etc/ssl/certs/ca-certificates.crt -m 10 https://httpbin.org/headers -H "Authorization: Bearer $RH_FAKE_KEY"' 2>&1 | grep -o 'Bearer [^"]*')
  if [ "$got" = "Bearer $RH_FAKE_KEY" ]; then log "allowed host (httpbin.org) received real key: YES"; else log "allowed host received: ${got:-nothing}"; fi
  other=$(msb exec $n -- sh -c 'curl -s --cacert /etc/ssl/certs/ca-certificates.crt -m 10 -o /dev/null -w "%{http_code}" https://postman-echo.com/headers -H "Authorization: Bearer $RH_FAKE_KEY"' 2>&1)
  log "sending placeholder to a non-allowed host (postman-echo.com): http=$other"
  cleanup "$n"
}

case "${1:-all}" in
  boot) boot;; memory) memory;; density) density;; mount) mount_test;; egress) egress;; secret) secret;;
  all) boot; memory; density; mount_test; egress; secret;;
  *) echo "usage: $0 [boot|memory|density|mount|egress|secret|all]"; exit 1;;
esac
