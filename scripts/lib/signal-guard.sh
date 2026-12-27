# shellcheck shell=bash
# Shell signal guard (#726, #734): the same rules as `batonly_core::signal_guard`.
# Source it (bash 3.2 and later, Linux and macOS); it defines functions only and
# sends nothing by itself.
#
#   . "$(dirname "$0")/../lib/signal-guard.sh"
#   sg_stop_pidfile "$STATE/gateway.pid" openclaw 30
#
# Rules every send goes through:
#   1. The pid is plain digits, compared as a number after leading zeros are
#      stripped (0123 is 123), 2..2147483647, and is not this shell, its
#      parent, or our own process group id. The stripped number is what is
#      signalled.
#   2. The target is the same process we meant: its start time still equals the
#      one recorded when we picked it (a reused pid has another start time),
#      and, when a NEEDLE is given, its command line still contains NEEDLE.
#   3. A group (kill -PGID) is signalled only when the target leads it and it
#      is not our group.
#   4. `kill` always gets `--`, and signals nothing on any doubt.
# A pid read from a file or tool output is never signalled bare.

# The process group of pid $1; empty if the process is gone.
sg_group_of() {
  if [ -r "/proc/$1/stat" ]; then
    sed 's/^.*) //' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f3
  else
    ps -o pgid= -p "$1" 2>/dev/null | tr -d ' '
  fi
}

# The start time of pid $1 (an opaque string); empty if the process is gone or
# a zombie (dead, only waiting to be reaped).
sg_start_of() {
  local st
  if [ -r "/proc/$1/stat" ]; then
    st="$(sed 's/^.*) //' "/proc/$1/stat" 2>/dev/null)"
    case "$st" in Z*) return 0 ;; esac
    echo "$st" | cut -d' ' -f20
  else
    st="$(ps -o stat=,lstart= -p "$1" 2>/dev/null | sed 's/^ *//')"
    case "$st" in Z*) return 0 ;; esac
    echo "$st" | sed 's/^[^ ]* *//;s/ *$//'
  fi
}

# The command line of pid $1, arguments separated by spaces.
sg_cmd_of() {
  if [ -r "/proc/$1/cmdline" ]; then
    tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null
  else
    ps -o command= -p "$1" 2>/dev/null
  fi
}

# Print $1 as a canonical decimal (no leading zeros); fail unless it is only
# digits. A padded 0$$ is $$, so it must not slip past a string comparison.
sg_canon() {
  local n="$1"
  case "$n" in '' | *[!0-9]*) return 1 ;; esac
  # At most ten characters as written, padding included (2147483647 is ten).
  [ "${#n}" -le 10 ] || return 1
  n="${n#"${n%%[!0]*}"}"
  [ -n "$n" ] || n=0
  printf '%s\n' "$n"
}

SG_OWN_GROUP="$(sg_group_of $$)"

# Succeeds only when $1 may ever be signalled.
sg_safe_pid() {
  local c o
  c="$(sg_canon "$1")" || return 1
  [ "$c" -ge 2 ] && [ "$c" -le 2147483647 ] || return 1
  [ -n "$SG_OWN_GROUP" ] || return 1
  for o in "$$" "$PPID" "${BASHPID:-$$}" "$SG_OWN_GROUP"; do
    # A blank or odd value of ours makes the test fail, and that refuses the pid.
    [ "$c" -ne "$(sg_canon "$o")" ] 2> /dev/null || return 1
  done
}

# Succeeds when pid $1 still has start time $2 (and is not gone).
sg_same() {
  [ -n "$2" ] && [ "$(sg_start_of "$1")" = "$2" ]
}

# Succeeds when the command line of pid $1 contains the fixed string $2.
sg_cmd_has() {
  case "$(sg_cmd_of "$1")" in *"$2"*) return 0 ;; *) return 1 ;; esac
}

# The kill target for pid $1: its group when it leads one that is not ours,
# else the pid; empty when the guard refuses the pid.
sg_target() {
  local g p
  p="$(sg_canon "$1")" || return 0
  sg_safe_pid "$p" || return 0
  g="$(sg_group_of "$p")"
  [ -n "$g" ] || return 0
  if [ "$g" = "$p" ] && [ "$g" != "$SG_OWN_GROUP" ]; then echo "-$p"; else echo "$p"; fi
}

# sg_send_if MODE SIGNAL PID START [NEEDLE]
# MODE is `pid` (only that process) or `group` (its group when it leads one).
# Sends nothing, and says why on stderr, unless every rule above holds.
sg_send_if() {
  local mode="$1" sig="$2" pid="$3" start="$4" needle="${5:-}" t
  # The signal name comes from the caller's environment sometimes (SIG=KILL).
  case "$sig" in '' | *[!ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789]*) echo "signal guard: refusing signal '$sig'" >&2; return 1 ;; esac
  if ! pid="$(sg_canon "$pid")" || ! sg_safe_pid "$pid"; then
    echo "signal guard: refusing pid '$3'" >&2
    return 1
  fi
  if ! sg_same "$pid" "$start"; then return 1; fi # gone, or the pid was reused
  if [ -n "$needle" ] && ! sg_cmd_has "$pid" "$needle"; then
    echo "signal guard: pid $pid is not '$needle'; not signalling" >&2
    return 1
  fi
  if [ "$mode" = group ]; then t="$(sg_target "$pid")"; else t="$pid"; fi
  [ -n "$t" ] || return 1
  kill "-$sig" -- "$t" 2>/dev/null || true
}

# sg_stop PID [NEEDLE] [GRACE_SECONDS=10] [MODE=pid]
# TERM, wait up to GRACE seconds, then KILL if it is still the same process.
# Returns 0 when nothing of it is left, 1 when refused or still running.
sg_stop() {
  local pid="$1" needle="${2:-}" grace="${3:-10}" mode="${4:-pid}" start i
  if ! pid="$(sg_canon "$pid")" || ! sg_safe_pid "$pid"; then
    echo "signal guard: refusing pid '$1'" >&2
    return 1
  fi
  start="$(sg_start_of "$pid")"
  [ -n "$start" ] || return 0 # already gone
  if ! sg_send_if "$mode" TERM "$pid" "$start" "$needle"; then
    sg_same "$pid" "$start" && return 1
    return 0
  fi
  i=0
  while sg_same "$pid" "$start" && [ "$i" -lt $((grace * 2)) ]; do
    sleep 0.5
    i=$((i + 1))
  done
  if sg_same "$pid" "$start"; then
    sg_send_if "$mode" KILL "$pid" "$start" "$needle" || true
    sleep 0.5
  fi
  sg_same "$pid" "$start" && return 1
  return 0
}

# sg_pidfile_write FILE PID: write "PID START" so a later stop can tell a reused
# pid from the process we started.
sg_pidfile_write() {
  printf '%s %s\n' "$2" "$(sg_start_of "$2")" > "$1"
}

# sg_stop_pidfile FILE [NEEDLE] [GRACE] [MODE]
# Stop the process a pid file names, then remove the file. The file holds "PID
# START" (sg_pidfile_write) or a bare PID from an older writer; a bare PID is
# only trusted when NEEDLE matches its command line.
sg_stop_pidfile() {
  local f="$1" needle="${2:-}" grace="${3:-10}" mode="${4:-pid}" pid start rest rc=0
  [ -f "$f" ] || return 0
  read -r pid start rest < "$f" || true
  if [ -z "${start:-}" ]; then
    if [ -z "$needle" ]; then
      echo "signal guard: $f has no start time and no name to check; not signalling" >&2
      rm -f "$f"
      return 1
    fi
    if sg_safe_pid "${pid:-}" && sg_cmd_has "$pid" "$needle"; then
      sg_stop "$pid" "$needle" "$grace" "$mode" || rc=1
    fi
  else
    # The start time may hold spaces on macOS (lstart): take the rest of the line.
    start="$start${rest:+ $rest}"
    if sg_safe_pid "${pid:-}" && sg_same "$pid" "$start"; then
      sg_stop "$pid" "$needle" "$grace" "$mode" || rc=1
    fi
  fi
  rm -f "$f"
  return "$rc"
}

# sg_pids_named NAME: pids of this user whose process name is exactly NAME,
# never this shell or its parent.
sg_pids_named() {
  local p
  for p in $(pgrep -u "$(id -u)" -x -- "$1" 2>/dev/null || true); do
    if sg_safe_pid "$p"; then echo "$p"; fi
  done
  return 0
}

# sg_stop_named NAME [GRACE]: stop every process of this user named exactly
# NAME. Succeeds when it stopped them all (like pkill), returns 3 when none ran.
sg_stop_named() {
  local name="$1" grace="${2:-10}" p n=0 rc=0
  for p in $(sg_pids_named "$name"); do
    n=$((n + 1))
    sg_stop "$p" "$name" "$grace" || rc=1
  done
  [ "$n" -gt 0 ] || return 3
  return "$rc"
}

# sg_listener_pids PORT: pids listening on TCP PORT (never ours).
sg_listener_pids() {
  local p
  case "$1" in '' | *[!0-9]*) return 0 ;; esac
  for p in $(lsof -tiTCP:"$1" -sTCP:LISTEN 2>/dev/null || true); do
    if sg_safe_pid "$p"; then echo "$p"; fi
  done
  return 0
}

# sg_stop_listeners PORT NEEDLE [GRACE]: stop what listens on PORT, only when
# its command line contains NEEDLE (a listener on a port is not necessarily
# ours, so a name is required). The port must be 1024..65535.
sg_stop_listeners() {
  local p
  if [ -z "${2:-}" ]; then echo "signal guard: sg_stop_listeners needs a name to check" >&2; return 1; fi
  sg_port_ok "$1" || { echo "signal guard: refusing port '$1'" >&2; return 1; }
  for p in $(sg_listener_pids "$1"); do sg_stop "$p" "$2" "${3:-10}" || true; done
}

# Succeeds when $1 is a TCP port number in 1024..65535.
sg_port_ok() {
  local c
  c="$(sg_canon "$1")" || return 1
  [ "${#c}" -le 5 ] && [ "$c" -ge 1024 ] && [ "$c" -le 65535 ]
}

# Succeeds when $1 is an absolute path of at least three components, without
# `.` or `..`, and not / /tmp /var /var/tmp /home /Users or $HOME: a sweep of
# a broad directory would hit unrelated processes.
sg_dir_ok() {
  local d="${1%/}" n
  case "$d" in /*) ;; *) return 1 ;; esac
  case "$d/" in */./* | */../* | *//*) return 1 ;; esac
  case "$d" in / | /tmp | /var | /var/tmp | /home | /Users | /private | /private/tmp | "${HOME:-/nonexistent-home}") return 1 ;; esac
  n="$(printf '%s' "$d" | tr -cd / | wc -c | tr -d ' ')"
  [ "$n" -ge 3 ]
}

# sg_pids_in_dir DIR: pids of this user with DIR (or a path inside it) as an
# argument, never this shell or its parent. A path that merely starts with the
# same letters (DIR-other) does not match. Unlike `pkill -f DIR`, it does not
# match a command line that only contains the text somewhere in a longer word.
sg_pids_in_dir() {
  local dir="${1%/}" pid cmd
  sg_dir_ok "$dir" || { echo "signal guard: refusing directory '$1': too broad" >&2; return 0; }
  while read -r pid cmd; do
    # Match first: the guard is slow, and most processes are not ours to look at.
    case " $cmd " in
      *" $dir "* | *" $dir/"* | *"=$dir "* | *"=$dir/"*)
        if sg_safe_pid "$pid"; then echo "$pid"; fi
        ;;
    esac
  done < <(ps -u "$(id -u)" -o pid= -o command= 2> /dev/null)
  return 0
}

# sg_stop_in_dir DIR [GRACE]: stop what sg_pids_in_dir lists.
sg_stop_in_dir() {
  local p
  for p in $(sg_pids_in_dir "$1"); do sg_stop "$p" "${1%/}" "${2:-10}" || true; done
}

# sg_safe_uid UID: print UID as a canonical decimal when a whole-user sweep
# (pkill -u, launchctl bootout) may use it: digits only, >= 500 (macOS system
# accounts sit below), at most 2147483647, and not 0, not our own UID and not
# the UID of the user who ran sudo. Fails and prints nothing otherwise.
sg_safe_uid() {
  local c o
  c="$(sg_canon "$1")" || return 1
  [ "$c" -ge 500 ] && [ "$c" -le 2147483647 ] || return 1
  for o in 0 "$(id -u)" "${SUDO_UID:-}"; do
    [ -n "$o" ] || continue
    o="$(sg_canon "$o")" || return 1
    [ "$c" -ne "$o" ] || return 1
  done
  printf '%s\n' "$c"
}
