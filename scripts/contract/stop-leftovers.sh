#!/usr/bin/env bash
# Stop the runtime processes a contract job left running under its own work
# directory (#258), for an `if: always()` step after the contract test.
#
#   scripts/contract/stop-leftovers.sh <DIR>
#
# A cancelled or timed-out job has its test binary killed by the runner before
# the harness can stop the gateways, and the runner's own orphan clean-up does
# not see them: they start with a cleared environment, so they lack its
# RUNNER_TRACKING_ID. This takes only this user's processes whose working
# directory, or one of whose arguments, is inside DIR (a directory the job
# made for itself), never this script or its parent. Each gets SIGTERM (its
# whole process group when it leads one other than this script's, as the
# gateways do), and SIGKILL after 10 s if it is still the same process (same
# start time).
# Linux only (/proc); elsewhere it does nothing. On Windows (Git Bash, MSYS2,
# Cygwin) it exits at once: the workflow cleans up with PowerShell there.
set -euo pipefail
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) echo "Windows: nothing to do here"; exit 0 ;;
esac
inside() { [[ "$1" == "$dir" || "$1" == "$dir"/* ]]; }

# Whether process directory $1 works in, or names a path in, DIR.
in_dir() {
  local cwd a
  cwd="$(readlink "$1/cwd" 2>/dev/null || true)"
  inside "${cwd% (deleted)}" && return 0
  while IFS= read -r -d '' a; do
    inside "$a" && return 0
  done < "$1/cmdline" 2>/dev/null
  return 1
}

# "pid start" for each matching process.
matches() {
  local p pid start
  for p in /proc/[0-9]*; do
    pid="${p#/proc/}"
    if [ "$pid" = "$$" ] || [ "$pid" = "$PPID" ] || [ "$pid" = "$BASHPID" ]; then
      continue
    fi
    [ "$(stat -c %u "$p" 2>/dev/null)" = "$uid" ] || continue
    in_dir "$p" || continue
    # The process may exit mid-scan: never let that end the scan (set -e).
    start="$(sg_start_of "$pid")" || continue
    [ -n "$start" ] && echo "$pid $start"
  done
  return 0
}

# The signal guard (#726, #734) is shared: scripts/lib/signal-guard.sh.
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/signal-guard.sh
. "$here/../lib/signal-guard.sh"

dir="${1:?usage: $0 <DIR>}"
[ -d /proc/self ] || { echo "no /proc: nothing to do"; exit 0; }
dir="$(cd "$dir" 2>/dev/null && pwd -P)" || { echo "$1: no such directory"; exit 0; }
case "$dir" in
  /|/tmp|/var/tmp|/home|"$HOME") echo "refusing $dir: too broad" >&2; exit 2 ;;
esac
uid="$(id -u)"

mapfile -t found < <(matches)
if [ "${#found[@]}" -eq 0 ]; then
  echo "nothing left running under $dir"
  exit 0
fi
for m in "${found[@]}"; do
  read -r pid start <<<"$m"
  echo "stopping $pid: $(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | cut -c1-200)"
  sg_send_if group TERM "$pid" "$start" || true
done
for _ in $(seq 1 50); do
  left=0
  for m in "${found[@]}"; do
    read -r pid start <<<"$m"
    sg_same "$pid" "$start" && left=1
  done
  [ "$left" = 0 ] && break
  sleep 0.2
done
for m in "${found[@]}"; do
  read -r pid start <<<"$m"
  if sg_same "$pid" "$start"; then
    echo "killing $pid"
    sg_send_if group KILL "$pid" "$start" || true
  fi
done
