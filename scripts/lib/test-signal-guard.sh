#!/usr/bin/env bash
# Test the shell signal guard (scripts/lib/signal-guard.sh, #726, #734).
#   scripts/lib/test-signal-guard.sh
# The only processes it ever signals are `sleep` children it started itself;
# the pid checks call the guard functions and send nothing. SIGNAL_GUARD_LIB
# points the test at another copy of the library (the mutation test does).
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/signal-guard.sh
. "${SIGNAL_GUARD_LIB:-$here/signal-guard.sh}"
set +e
fail=0
bad() { echo "FAIL: $*"; fail=1; }

kids=()
# The start time is read with plain ps, not with the library under test: the
# trap kills a child only while its pid still has the start time it had when it
# was spawned, so a pid the system reused for another process is left alone.
_started() { ps -o lstart= -p "$1" 2>/dev/null | sed 's/^ *//'; }
track() { kids+=("$1|$(_started "$1")"); }
# shellcheck disable=SC2329 # run by the trap
cleanup() {
  local k pid st
  for k in "${kids[@]:-}"; do
    pid="${k%%|*}"; st="${k#*|}"
    [ -n "$pid" ] && [ -n "$st" ] && [ "$(_started "$pid")" = "$st" ] && kill -KILL -- "$pid" 2>/dev/null
  done
  rm -rf "${tmp:-/nonexistent-never}"
}
tmp="$(mktemp -d)"
trap cleanup EXIT

alive() { # pid: running and not a zombie
  builtin kill -0 "$1" 2>/dev/null || return 1
  case "$(ps -o stat= -p "$1" 2>/dev/null)" in Z*) return 1 ;; esac
  return 0
}
gone_soon() { # pid: gone within 3 s
  local i
  for _ in 1 2 3 4 5 6; do alive "$1" || return 0; sleep 0.5; done
  return 1
}
spawn() { "$@" > /dev/null 2>&1 & CHILD=$!; track "$CHILD"; disown "$CHILD" 2>/dev/null; }

# --- pid validation (nothing is sent) ---
refuse() { sg_safe_pid "$1" && bad "accepted '$1' ($2)"; }
accept() { sg_safe_pid "$1" || bad "refused '$1' ($2)"; }
refuse "" empty
refuse "abc" letters
refuse "12a" mixed
refuse "-5" negative
refuse "-1" minus-one
refuse "1 2" space
refuse 0 zero
refuse 00 padded-zero
refuse 1 init
refuse 01 padded-init
refuse 2147483648 over-range
refuse 4294967295 wraps-to-minus-one
refuse 12345678901 eleven-digits
refuse 00000000001 padded-one
refuse 00000000002 eleven-characters-padded
accept 99999 foreign
accept 00099999 padded-foreign
accept 2147483647 max
# Our own ids. Our group id is not always a pid refused by another rule (in a
# container the test is often its own group leader), so each is checked with
# the group id set apart from the pid, and zero-padded too: 0$$ is $$.
saved_group="$SG_OWN_GROUP"; SG_OWN_GROUP=424242
refuse "$$" own-pid
refuse "0$$" padded-own-pid
refuse "00$$" doubly-padded-own-pid
refuse "$PPID" parent
refuse "0$PPID" padded-parent
refuse "${BASHPID:-$$}" bashpid
refuse "0${BASHPID:-$$}" padded-bashpid
refuse 424242 "group id of this shell, set apart from its pid"
refuse 0424242 "padded group id"
refuse 000424242 "doubly padded group id"
accept 424243 "next to our group id"
SG_OWN_GROUP="$saved_group"
refuse "$SG_OWN_GROUP" own-group
refuse "0$SG_OWN_GROUP" padded-own-group
[ -z "$(sg_target 1)" ] || bad "target 1 not empty"
[ -z "$(sg_target 01)" ] || bad "target 01 not empty"
[ -z "$(sg_target "$SG_OWN_GROUP")" ] || bad "target own group not empty"
[ "$(sg_canon 0042)" = 42 ] || bad "canon of 0042"
[ "$(sg_canon 000)" = 0 ] || bad "canon of 000"
sg_canon "4x" > /dev/null && bad "canon accepted 4x"
# Whole-user sweeps (macOS runner uninstall): only a canonical, ordinary UID.
uid_ok() { [ "$(sg_safe_uid "$1" 2> /dev/null)" = "$2" ] || bad "sg_safe_uid '$1' should give '$2'"; }
uid_no() { sg_safe_uid "$1" > /dev/null 2>&1 && bad "sg_safe_uid accepted '$1' ($2)"; }
uid_ok 9001 9001
uid_ok 0009002 9002
uid_no 0 root
uid_no 00 padded-root
uid_no "" empty
uid_no 499 system-account
uid_no 100 system-account
uid_no "-501" negative
uid_no 5x1 mixed
uid_no 2147483648 over-range
uid_no 00000000501 eleven-characters
own_uid="$(id -u)"
if [ "$own_uid" -ge 500 ]; then
  uid_no "$own_uid" own-uid
  uid_no "00$own_uid" padded-own-uid
fi
saved_sudo="${SUDO_UID:-}"; SUDO_UID=777
uid_no 777 sudo-user
uid_no 0777 padded-sudo-user
uid_ok 778 778
if [ -n "$saved_sudo" ]; then SUDO_UID="$saved_sudo"; else unset SUDO_UID; fi
# Breadth of a directory sweep, and of a port.
dir_no() { sg_dir_ok "$1" && bad "sg_dir_ok accepted '$1'"; }
dir_no ""
dir_no /
dir_no .
dir_no ..
dir_no /tmp
dir_no /tmp/
dir_no /var
dir_no /var/tmp
dir_no "$HOME"
dir_no /tmp/x
dir_no relative/a/b/c
dir_no /a/../b/c
dir_no /a/./b/c
dir_no /a//b/c
sg_dir_ok /tmp/job/work || bad "sg_dir_ok refused /tmp/job/work"
port_no() { sg_port_ok "$1" && bad "sg_port_ok accepted '$1'"; }
port_no ""; port_no 0; port_no 80; port_no 1023; port_no 65536; port_no 99999999; port_no "80;id"; port_no -1
sg_port_ok 1024 || bad "port 1024"
sg_port_ok 65535 || bad "port 65535"
# Listener enumeration is replaced for this case: the real one (lsof by port
# number) also finds a listener of another process on the same port on another
# address (::1, 127.0.0.2), which this test must never signal. The stand-in
# names the test's own `sleep` child as "the listener", so a library that lost
# its empty-name refusal could only signal that child.
spawn sleep 300; lpid=$CHILD
real_listener_pids="$(declare -f sg_listener_pids)"
sg_listener_pids() { echo "$lpid"; }
sg_stop_listeners 40000 "" 1 2> /dev/null && bad "sg_stop_listeners without a name"
alive "$lpid" || bad "sg_stop_listeners without a name signalled the listener"
eval "$real_listener_pids"

# Every kill the library issues must carry `--` and a canonical target.
KILL_LOG="$tmp/kill.log"
: > "$KILL_LOG"
kill() { printf '%s\n' "$*" >> "$KILL_LOG"; builtin kill "$@"; }

# --- 1. the target is gone ---
spawn sleep 300; p=$CHILD; s="$(sg_start_of "$p")"
[ -n "$s" ] || bad "no start time for a live child"
kill -KILL -- "$p"; sleep 0.3
sg_send_if pid TERM "$p" "$s" && bad "sent to a process that is gone"
sg_stop "$p" sleep 1 || bad "stopping a gone process did not succeed"
[ -z "$(sg_start_of "$p")" ] || bad "start time for a gone process"

# --- 2. the pid was reused by another process (start time differs) ---
spawn sleep 301; p=$CHILD
sg_send_if pid TERM "$p" "not-the-recorded-start" && bad "signalled a pid with another start time"
sleep 0.3; alive "$p" || bad "pid reuse: the other process was killed"
sg_send_if pid TERM "$p" "" && bad "signalled with no recorded start time"
alive "$p" || bad "empty start: the process was killed"
# A pid file from an older writer, or a stale one, names a process that is not ours.
printf '%s 99999999\n' "$p" > "$tmp/stale.pid"
sg_stop_pidfile "$tmp/stale.pid" sleep 1
alive "$p" || bad "stale pid file killed the process"
[ ! -f "$tmp/stale.pid" ] || bad "stale pid file was kept"
# The matching start time does stop it (the guard is not just refusing everything).
s="$(sg_start_of "$p")"
sg_send_if pid TERM "$p" "$s" || bad "refused the process it started"
gone_soon "$p" || bad "matching start time did not stop the process"

# --- 2b. a zero-padded pid reaches the right process, canonically ---
spawn sleep 312; p=$CHILD; s="$(sg_start_of "$p")"
sg_send_if pid TERM "00$p" "$s" || bad "padded pid refused"
gone_soon "$p" || bad "padded pid did not stop the process"
grep -q -- "^-TERM -- $p\$" "$KILL_LOG" || bad "padded pid was not sent as $p"

# --- 3. process group mismatch ---
spawn sleep 302; p=$CHILD
[ "$(sg_group_of "$p")" = "$SG_OWN_GROUP" ] || bad "test child is not in our group"
[ "$(sg_target "$p")" = "$p" ] || bad "target of a non-leader is not the bare pid"
[ "$(sg_target "$p")" != "-$SG_OWN_GROUP" ] || bad "target is our own group"
s="$(sg_start_of "$p")"
sg_send_if group TERM "$p" "$s" || bad "group mode refused a plain child"
gone_soon "$p" || bad "group mode did not stop a non-leader child"
if command -v python3 > /dev/null 2>&1; then
  # A group leader with a member: group mode takes both, pid mode only the leader.
  python3 -c '
import os, sys
os.setpgid(0, 0)
child = os.fork()
if child == 0:
    os.execvp("sleep", ["sleep", "303"])
open(sys.argv[1], "w").write(str(child))
os.execvp("sleep", ["sleep", "304"])
' "$tmp/member.pid" > /dev/null 2>&1 &
  leader=$!; track "$leader"; disown "$leader" 2>/dev/null
  for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$tmp/member.pid" ] && break; sleep 0.2; done
  member="$(cat "$tmp/member.pid" 2>/dev/null)"
  track "$member"
  [ "$(sg_group_of "$leader")" = "$leader" ] || bad "python child did not lead a group"
  [ "$(sg_target "$leader")" = "-$leader" ] || bad "target of a group leader is not -pid"
  s="$(sg_start_of "$leader")"
  sg_send_if group TERM "$leader" "$s" || bad "group mode refused a group leader"
  gone_soon "$leader" || bad "group leader not stopped"
  gone_soon "$member" || bad "group member survived a group signal"
fi

# --- 4. name collision ---
spawn sleep 305; p=$CHILD; s="$(sg_start_of "$p")"
sg_send_if pid TERM "$p" "$s" gateway-not-this && bad "signalled a process whose command did not match"
sleep 0.3; alive "$p" || bad "name collision: the other process was killed"
printf '%s\n' "$p" > "$tmp/bare.pid"
sg_stop_pidfile "$tmp/bare.pid" gateway-not-this 1
alive "$p" || bad "bare pid file with a wrong name killed the process"
printf '%s\n' "$p" > "$tmp/bare.pid"
sg_stop_pidfile "$tmp/bare.pid" "" 1 && bad "bare pid file with no name was accepted"
alive "$p" || bad "bare pid file with no name killed the process"
printf '%s\n' "$p" > "$tmp/bare.pid"
sg_stop_pidfile "$tmp/bare.pid" "sleep 305" 2 || bad "matching name was refused"
gone_soon "$p" || bad "matching name did not stop the process"
# By name: a uniquely named script is stopped; a plain `sleep` is not. A script's
# process name is its file name on Linux but the interpreter on macOS, so the
# case runs only where pgrep can see the name.
printf '#!/bin/sh\nwhile :; do sleep 1; done\n' > "$tmp/sgt$$"
chmod +x "$tmp/sgt$$"
spawn "$tmp/sgt$$"; named=$CHILD
spawn sleep 307; decoy=$CHILD
sleep 0.5
if [ -n "$(sg_pids_named "sgt$$")" ]; then
  sg_stop_named "sgt$$" 2 || bad "stop by name failed"
  gone_soon "$named" || bad "named process not stopped"
  alive "$decoy" || bad "name collision: a differently named process was killed"
  sg_stop_named "sgt$$" 1
  [ $? -eq 3 ] || bad "nothing named: expected status 3"
else
  echo "note: pgrep does not see script names on this system; by-name case skipped"
fi

# --- 5. the signal name comes from the environment sometimes (SIG=...) ---
spawn sleep 308; p=$CHILD; s="$(sg_start_of "$p")"
for badsig in "" "-9" "TERM -9" "0" "term" 'TERM;id'; do
  # "0" is plain digits and allowed (a liveness probe); everything else is refused.
  [ "$badsig" = 0 ] && continue
  sg_send_if pid "$badsig" "$p" "$s" 2> /dev/null && bad "accepted signal '$badsig'"
done
sleep 0.3; alive "$p" || bad "a refused signal name still killed the process"
sg_send_if pid TERM "$p" "$s" || bad "TERM refused"
gone_soon "$p" || bad "TERM did not stop the process"

# --- 6. sweep of a directory: whole path arguments only ---
mkdir -p "$tmp/work" "$tmp/work-other"
bash -c 'while :; do sleep 1; done' "$tmp/work" > /dev/null 2>&1 & inside=$!; track "$inside"; disown "$inside" 2> /dev/null
bash -c 'while :; do sleep 1; done' "$tmp/work-other" > /dev/null 2>&1 & sibling=$!; track "$sibling"; disown "$sibling" 2> /dev/null
bash -c 'while :; do sleep 1; done' "$tmp/work/sub/file" > /dev/null 2>&1 & below=$!; track "$below"; disown "$below" 2> /dev/null
sleep 0.5
sg_stop_in_dir "$tmp/work" 2
gone_soon "$inside" || bad "directory sweep missed a process with the directory as an argument"
gone_soon "$below" || bad "directory sweep missed a process with a path below the directory"
alive "$sibling" || bad "directory sweep killed a sibling path that only shares a prefix"

# --- 7. what was actually sent ---
[ -s "$KILL_LOG" ] || bad "the kill log is empty: the test sent nothing"
if grep -Ev '^-[A-Z0-9]+ -- -?[1-9][0-9]*$' "$KILL_LOG" | grep -Ev '^-KILL -- [0-9]+$' > "$tmp/odd.log"; then
  bad "a kill without -- or with a padded target: $(head -1 "$tmp/odd.log")"
fi

[ "$fail" = 0 ] && echo "signal guard: ok"
exit "$fail"
