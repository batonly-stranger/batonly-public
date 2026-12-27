#!/usr/bin/env bash
# Run an npm install with a no-progress bound and one retry (#1860).
#
#   scripts/contract/npm-bounded.sh <LABEL> <LOGDIR> <WATCH>... -- <COMMAND>...
#
# On the arm64 Linux containers a `latest` install takes about 25 min and
# still finishes (the Node download alone about 5), so a plain limit of a
# few minutes would stop every one of them. Instead an attempt is stopped
# when the WATCH folders (the npm cache and the package folder) have not
# grown for 5 min, or after 40 min in all: TERM to its whole process group,
# KILL 10 s later (npm has ignored TERM, train 216). A failed attempt is
# run once more; the first attempt's output is printed before the second.
# The output of attempt N is kept in LOGDIR/npm-attempt-N.log and printed
# when the attempt ends. LABEL (`openclaw@VERSION`) names the package in
# the messages.
#
# The limits, in seconds, can be lowered for scripts/ci/test_npm_bounded.py:
# BATONLY_NPM_IDLE_SECS (300), BATONLY_NPM_CAP_SECS (2400),
# BATONLY_NPM_GRACE_SECS (10), BATONLY_NPM_POLL_SECS (5).
set -uo pipefail

label="${1:?usage: $0 <LABEL> <LOGDIR> <WATCH>... -- <COMMAND>...}"
logdir="${2:?usage: $0 <LABEL> <LOGDIR> <WATCH>... -- <COMMAND>...}"
shift 2
watch=()
while [ $# -gt 0 ] && [ "$1" != -- ]; do watch+=("$1"); shift; done
[ $# -gt 1 ] && [ ${#watch[@]} -gt 0 ] || {
  echo "usage: $0 <LABEL> <LOGDIR> <WATCH>... -- <COMMAND>..." >&2; exit 2; }
shift

num() { case "$2" in ''|*[!0-9]*) echo "$1" ;; *) echo "$2" ;; esac; }
idle="$(num 300 "${BATONLY_NPM_IDLE_SECS:-}")"
cap="$(num 2400 "${BATONLY_NPM_CAP_SECS:-}")"
grace="$(num 10 "${BATONLY_NPM_GRACE_SECS:-}")"
poll="$(num 5 "${BATONLY_NPM_POLL_SECS:-}")"
mkdir -p "$logdir"

# Kilobytes under the watched folders (a missing one counts 0).
size() {
  local total=0 d k
  for d in "${watch[@]}"; do
    [ -e "$d" ] || continue
    k="$(du -sk "$d" 2>/dev/null | awk '{print $1}')"
    total=$((total + ${k:-0}))
  done
  echo "$total"
}

# One attempt; returns the command's status, or 124 when it was stopped.
attempt() {
  local n="$1" log="$logdir/npm-attempt-$1.log" pid start last seen why=""
  shift
  # Job control on: the command gets a process group of its own, so the
  # stop reaches every process npm started.
  set -m
  "$@" >"$log" 2>&1 &
  pid=$!
  set +m
  start=$SECONDS
  last="$(size)"
  seen=$SECONDS
  while kill -0 "$pid" 2>/dev/null; do
    sleep "$poll"
    local now
    now="$(size)"
    if [ "$now" != "$last" ]; then last="$now"; seen=$SECONDS; fi
    if [ $((SECONDS - seen)) -ge "$idle" ]; then
      why="made no progress for $((SECONDS - seen)) s ($(((SECONDS - seen) / 60)) min): the npm cache and the package folder did not grow"
    elif [ $((SECONDS - start)) -ge "$cap" ]; then
      why="was still running after $((SECONDS - start)) s ($(((SECONDS - start) / 60)) min), the cap per attempt"
    fi
    if [ -n "$why" ]; then
      kill -TERM -- "-$pid" 2>/dev/null
      local t=0
      while kill -0 -- "-$pid" 2>/dev/null && [ "$t" -lt "$grace" ]; do sleep 1; t=$((t + 1)); done
      kill -KILL -- "-$pid" 2>/dev/null
      wait "$pid" 2>/dev/null
      cat "$log"
      echo "$label: npm attempt $n of 2 $why; stopped (TERM, then KILL after $grace s)" >&2
      return 124
    fi
  done
  wait "$pid"
  local rc=$?
  cat "$log"
  return "$rc"
}

attempt 1 "$@"
rc=$?
[ "$rc" -eq 0 ] && exit 0
echo "$label: npm attempt 1 of 2 failed (status $rc); its output is above and in $logdir/npm-attempt-1.log; trying once more" >&2
attempt 2 "$@"
rc=$?
[ "$rc" -eq 0 ] && exit 0
echo "$label: npm failed twice (last status $rc); the outputs are above and in $logdir/npm-attempt-1.log and npm-attempt-2.log" >&2
exit 1
