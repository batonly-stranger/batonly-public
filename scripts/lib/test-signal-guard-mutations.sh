#!/usr/bin/env bash
# Mutation check for the shell signal guard: remove one safety check at a time
# from a copy of scripts/lib/signal-guard.sh and require that
# scripts/lib/test-signal-guard.sh then FAILS. A mutant the test lets through
# means the test does not cover that check.
#   scripts/lib/test-signal-guard-mutations.sh
# Needs python3. Only the copy is changed; the tests signal only their own
# `sleep` children.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
command -v python3 > /dev/null || { echo "python3 is required"; exit 2; }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# name ~ exact text in the library ~ replacement
# (sg_send_if also re-checks the name, so dropping the name check in
# sg_stop_pidfile alone is an equivalent mutant and is not listed.)
# shellcheck disable=SC2016 # the texts hold literal $ signs
mutants=(
  'no-start-time-check~if ! sg_same "$pid" "$start"; then return 1; fi~:'
  'no-command-check~if [ -n "$needle" ] && ! sg_cmd_has "$pid" "$needle"; then~if false; then'
  'always-group-target~if [ "$g" = "$p" ] && [ "$g" != "$SG_OWN_GROUP" ]; then~if true; then'
  'no-own-group-refusal~for o in "$$" "$PPID" "${BASHPID:-$$}" "$SG_OWN_GROUP"; do~for o in "$$" "$PPID" "${BASHPID:-$$}"; do'
  'no-parent-refusal~for o in "$$" "$PPID" "${BASHPID:-$$}" "$SG_OWN_GROUP"; do~for o in "$$" "${BASHPID:-$$}" "$SG_OWN_GROUP"; do'
  'no-own-pid-refusal~for o in "$$" "$PPID" "${BASHPID:-$$}" "$SG_OWN_GROUP"; do~for o in "$PPID" "$SG_OWN_GROUP"; do'
  'no-range-check~[ "$c" -ge 2 ] && [ "$c" -le 2147483647 ] || return 1~:'
  'no-zero-padding-strip~n="${n#"${n%%[!0]*}"}"~:'
  'no-length-check~[ "${#n}" -le 10 ] || return 1~:'
  'kill-without-dashes~kill "-$sig" -- "$t" 2>/dev/null || true~kill "-$sig" "$t" 2>/dev/null || true'
  'uid-floor-too-low~[ "$c" -ge 500 ] && [ "$c" -le 2147483647 ] || return 1~[ "$c" -ge 100 ] && [ "$c" -le 2147483647 ] || return 1'
  'uid-own-not-checked~for o in 0 "$(id -u)" "${SUDO_UID:-}"; do~for o in 0 "${SUDO_UID:-}"; do'
  'uid-sudo-not-checked~for o in 0 "$(id -u)" "${SUDO_UID:-}"; do~for o in 0 "$(id -u)"; do'
  'no-directory-breadth-check~[ "$n" -ge 3 ]~:'
  'no-port-range-check~[ "${#c}" -le 5 ] && [ "$c" -ge 1024 ] && [ "$c" -le 65535 ]~:'
  'listeners-without-name~if [ -z "${2:-}" ]; then echo "signal guard: sg_stop_listeners~if false; then echo "signal guard: sg_stop_listeners'
  'stale-pidfile-trusted~if sg_safe_pid "${pid:-}" && sg_same "$pid" "$start"; then~if sg_safe_pid "${pid:-}"; then'
  'bare-pidfile-without-name~if [ -z "$needle" ]; then~if false; then'
  'no-signal-name-check~case "$sig" in '"''"' | *[!ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789]*) echo~case "$sig" in NEVER) echo'
  'directory-prefix-match~*" $dir "* | *" $dir/"* | *"=$dir "* | *"=$dir/"*)~*" $dir"* | *"=$dir"*)'
)

echo "baseline"
"$here/test-signal-guard.sh" > "$tmp/base.out" 2>&1 || { cat "$tmp/base.out"; echo "FAIL: the unmutated library fails its test"; exit 1; }

status=0
for m in "${mutants[@]}"; do
  IFS='~' read -r name from to <<< "$m"
  if ! python3 -I - "$here/signal-guard.sh" "$tmp/$name.sh" "$from" "$to" << 'PY'
import sys
src, dst, old, new = sys.argv[1:5]
text = open(src).read()
if text.count(old) != 1:
    sys.exit(f"mutation text found {text.count(old)} times, expected once: {old!r}")
open(dst, "w").write(text.replace(old, new))
PY
  then
    echo "FAIL: mutation '$name' did not apply"; status=1; continue
  fi
  if SIGNAL_GUARD_LIB="$tmp/$name.sh" "$here/test-signal-guard.sh" > "$tmp/$name.out" 2>&1; then
    echo "FAIL: mutant '$name' survived: the test does not need that check"; status=1
  else
    echo "killed: $name ($(grep -c '^FAIL' "$tmp/$name.out") failing checks)"
  fi
done
[ "$status" = 0 ] && echo "signal guard mutations: all killed"
exit "$status"
