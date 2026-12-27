#!/usr/bin/env bash
# Get the Hermes source for install-hermes.sh (sourced, not run).
#
# Why: the contract legs fetched Hermes with one bare `git fetch --depth 1`
# over a slow, lossy uplink (a 113 MB shallow transfer of a repository that
# advertises ~159,000 refs). It took 7 to 16 minutes and died mid-stream
# (curl 92 HTTP/2 CANCEL, GnuTLS -9, early EOF, invalid index-pack output).
#
# What this does, in order:
#   1. A persistent bare MIRROR of HERMES_REPO outside the prefix (the
#      contract dir is wiped on every job): ${BATONLY_CONTRACT_CACHE:-
#      $HOME/.cache/batonly-contract}/hermes.git. A commit already in it costs
#      no network; a new one is fetched with `--depth 1` (objects already
#      there are not re-sent), checked (exact commit, `git fsck
#      --connectivity-only`) and kept under refs/batonly/<sha>. PREFIX/src is
#      then made from the mirror locally. A corrupt mirror is deleted and
#      refilled once.
#   2. Every network call retries with backoff, fails a stalled transfer fast
#      (http.lowSpeedLimit/Time), drops to HTTP/1.1 after an HTTP/2 error and
#      stops at one time budget for the whole install.
#   3. If the mirror path fails for a reason other than the network (no
#      usable cache dir, lock timeout, a bad mirror), the old behaviour (a
#      shallow fetch straight into PREFIX/src, with the same retries) runs. A
#      network failure of the mirror path is not repeated directly: the link
#      just failed, and the budget is shared.
# Trust: the mirror is the runner user's own directory, so what is in it is
# never trusted. Under the lock, before any git command touches an existing
# mirror, its `config` is rewritten to fixed content (never read), and its
# hooks, info/ and alternates are removed; every fetch into it names the URL
# of HERMES_REPO explicitly; PREFIX/src is filled by an ordinary fetch (every
# object re-hashed) and must end at the exact commit asked for. The cache dir
# must be an absolute path, mode 700, owned by the user and not a symlink.
# Windows (Git Bash) uses no mirror and no lock, and has no `timeout`
# wrapper: one slow attempt there is bounded by the job's own timeout.
#
# Settings (environment; all optional):
#   BATONLY_CONTRACT_CACHE          cache dir (default $HOME/.cache/batonly-contract)
#   BATONLY_CONTRACT_NO_MIRROR=1    skip the mirror (direct fetch with retries)
#   BATONLY_CONTRACT_FETCH_TRIES    attempts per network call (default 5)
#   BATONLY_CONTRACT_FETCH_BUDGET   seconds for the whole install, the lock wait included (default 2400)
#   BATONLY_CONTRACT_BACKOFF        first wait between attempts, doubling (default 5)
#   BATONLY_CONTRACT_LOW_SPEED      bytes/s below which a transfer is stalled (default 5000)
#   BATONLY_CONTRACT_LOW_SPEED_TIME seconds a transfer may stay stalled (default 60)
#   BATONLY_CONTRACT_LOCK_TIMEOUT   seconds to wait for the mirror lock (default 600)
# Test only (ignored unless BATONLY_CONTRACT_TEST=1):
#   BATONLY_CONTRACT_HERMES_REPO    replaces HERMES_REPO; only an absolute path or file:// URL is honoured

# `windows` is set by the caller (install-hermes.sh).
: "${windows:=0}"
HS_T0=$SECONDS

hs_log() { echo "hermes source: $*" >&2; }

if [ "${BATONLY_CONTRACT_TEST:-}" = 1 ] && [ -n "${BATONLY_CONTRACT_HERMES_REPO:-}" ]; then
  case "$BATONLY_CONTRACT_HERMES_REPO" in
    /*|file://*)
      HERMES_REPO="$BATONLY_CONTRACT_HERMES_REPO"
      hs_log "TEST MODE: using $HERMES_REPO instead of the real repository" ;;
    *) hs_log "ignoring the test repository override (not a local path or file:// URL)" ;;
  esac
fi

HS_FLAGS=()      # `git -c` flags of the network call being made
HS_OUT=""        # stdout of the last successful hs_net_git
HS_H1=0          # 1 once HTTP/2 failed: stay on HTTP/1.1
HS_HEAD=""       # result of hermes_ls_remote_head
HS_COMMIT=""

# Local trouble (full disk, damaged objects) as opposed to the network. An
# error that also carries a connection marker counts as the network: a cut
# transfer can end in "invalid index-pack output".
HS_LOCAL='No space left on device|[Dd]isk quota|Read-only file system|unable to (create|write|open|append)|cannot (create|write)|bad object|is empty|[Cc]orrupt|Permission denied|index-pack'
HS_CONN='early EOF|RPC failed|curl [0-9]+|GnuTLS|OpenSSL|SSL_|TLS|[Tt]imed out|[Tt]imeout|Connection (reset|refused|timed)|unexpected disconnect|hung up|Could not resolve|HTTP/2|stream .*CANCEL'
HS_LAST_LOCAL=0  # 1 when the last failed hs_net_git was local trouble

# Errors that will not go away by trying again.
HS_PERMANENT='couldn.t find remote ref|not our ref|[Rr]epository not found|does not appear to be a git repository|Authentication failed|could not read Username'

# hs_net_git <label> <git args...>: git with retries; stdout in $HS_OUT.
# One time budget (BATONLY_CONTRACT_FETCH_BUDGET) covers every call of the install.
hs_net_git() {
  local label="$1"; shift
  local tries="${BATONLY_CONTRACT_FETCH_TRIES:-5}"
  local budget="${BATONLY_CONTRACT_FETCH_BUDGET:-2400}"
  local wait="${BATONLY_CONTRACT_BACKOFF:-5}"
  local speed="${BATONLY_CONTRACT_LOW_SPEED:-5000}"
  local stime="${BATONLY_CONTRACT_LOW_SPEED_TIME:-60}"
  local n=1 rc left proto errf outf
  HS_LAST_LOCAL=0
  errf="$(mktemp)"; outf="$(mktemp)"
  while :; do
    left=$((budget - (SECONDS - HS_T0)))
    if [ "$left" -le 0 ]; then
      hs_log "$label: the time budget of ${budget}s is used up"; rm -f "$errf" "$outf"; return 1
    fi
    proto="HTTP/2"
    HS_FLAGS=(-c "http.lowSpeedLimit=$speed" -c "http.lowSpeedTime=$stime"
              -c core.hooksPath=/dev/null -c core.fsmonitor=false -c gc.auto=0 -c maintenance.auto=false
              -c core.commitGraph=false -c core.multiPackIndex=false)
    if [ "$HS_H1" = 1 ] || [ "$n" -ge 3 ]; then
      HS_FLAGS+=(-c http.version=HTTP/1.1); proto="HTTP/1.1"
    fi
    hs_log "$label: attempt $n/$tries ($proto, below ${speed} B/s for ${stime}s counts as stalled, ${left}s of budget left)"
    local runner=()
    if [ "$windows" != 1 ] && command -v timeout >/dev/null 2>&1; then runner=(timeout "$left"); fi
    rc=0
    # fd 8 (the lock) is not passed on to git or anything it starts.
    GIT_NO_REPLACE_OBJECTS=1 GIT_TERMINAL_PROMPT=0 ${runner[@]+"${runner[@]}"} git "${HS_FLAGS[@]}" "$@" >"$outf" 2>"$errf" 8>&- || rc=$?
    if [ "$rc" = 0 ]; then
      cat "$errf" >&2; HS_OUT="$(cat "$outf")"; rm -f "$errf" "$outf"; return 0
    fi
    hs_log "$label: attempt $n failed (exit $rc): $(tail -n 3 "$errf" | tr '\n' ' ')"
    if grep -qE "$HS_LOCAL" "$errf" && ! grep -qiE "$HS_CONN" "$errf"; then
      HS_LAST_LOCAL=1
      hs_log "$label: local trouble, not a network failure (see the line above); not retrying"; rm -f "$errf" "$outf"; return 1
    fi
    if grep -qE "$HS_PERMANENT" "$errf"; then
      hs_log "$label: not retrying (the server answered with a permanent error)"; rm -f "$errf" "$outf"; return 1
    fi
    if grep -qiE 'HTTP/2|curl 92|stream .* (was not closed|CANCEL)' "$errf"; then HS_H1=1; fi
    if [ "$n" -ge "$tries" ]; then
      hs_log "$label: giving up after $n attempts"; rm -f "$errf" "$outf"; return 1
    fi
    hs_log "$label: waiting ${wait}s"
    sleep "$wait"
    wait=$((wait * 2)); n=$((n + 1))
  done
}

# hermes_ls_remote_head: sets HS_HEAD to the sha of HERMES_REPO's HEAD, with
# retries. Call it without a command substitution (HS_H1 would be lost).
hermes_ls_remote_head() {
  local sha
  HS_HEAD=""
  hs_net_git "ls-remote HEAD" ls-remote "$HERMES_REPO" HEAD || return 1
  sha="$(printf '%s\n' "$HS_OUT" | cut -f1 | head -n 1)"
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { hs_log "ls-remote returned no commit id"; return 1; }
  # shellcheck disable=SC2034 # read by install-hermes.sh, which sources this file
  HS_HEAD="$sha"
}

# --- lock -------------------------------------------------------------------
# flock where there is one (released by the kernel when the process ends).
# Otherwise a symlink whose target is the holder's pid: creating it is atomic
# and carries the pid in one step. A lock whose holder is gone is taken over by
# renaming it away. This is not exclusive in every interleaving: with three
# or more processes a waiter can rename a live holder's fresh lock away and
# put it back too late. Only machines without flock use it. A dead holder's
# pid reused by another process makes waiters wait out the timeout, then
# fetch directly.
HS_LOCK_KIND=""
HS_LOCK_LINK=""

hs_unlock() {
  case "$HS_LOCK_KIND" in
    flock) exec 8>&- ;;
    # only if the lock is still ours
    link) [ "$(readlink "$HS_LOCK_LINK" 2>/dev/null)" = "$$" ] && rm -f "$HS_LOCK_LINK" ;;
  esac
  HS_LOCK_KIND=""
}

hs_lock() {
  local cache="$1" timeout="${BATONLY_CONTRACT_LOCK_TIMEOUT:-600}" pid got
  local deadline=$((SECONDS + timeout))
  if command -v flock >/dev/null 2>&1; then
    exec 8>"$cache/hermes.lock" || return 1
    if ! flock -w "$timeout" 8; then exec 8>&-; return 1; fi
    HS_LOCK_KIND=flock
  else
    HS_LOCK_LINK="$cache/hermes.lock.link"
    until ln -sn "$$" "$HS_LOCK_LINK" 2>/dev/null; do
      pid="$(readlink "$HS_LOCK_LINK" 2>/dev/null || true)"
      if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
        if mv "$HS_LOCK_LINK" "$HS_LOCK_LINK.stale.$$" 2>/dev/null; then
          got="$(readlink "$HS_LOCK_LINK.stale.$$" 2>/dev/null || true)"
          if [ "$got" = "$pid" ]; then
            rm -f "$HS_LOCK_LINK.stale.$$"
          else
            # A live holder's new lock: put it back.
            [ -z "$got" ] || ln -sn "$got" "$HS_LOCK_LINK" 2>/dev/null || true
            rm -f "$HS_LOCK_LINK.stale.$$"
          fi
        fi
        continue
      fi
      [ "$SECONDS" -lt "$deadline" ] || return 1
      sleep 1
    done
    HS_LOCK_KIND="link"
  fi
  trap hs_unlock EXIT
}

# --- mirror -----------------------------------------------------------------
HS_CACHE=""

# A git command against the mirror: no hooks, no fsmonitor, no auto gc, and
# the lock's fd closed.
hs_mgit() {
  GIT_NO_REPLACE_OBJECTS=1 git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c gc.auto=0 -c maintenance.auto=false \
    -c core.commitGraph=false -c core.multiPackIndex=false -C "$1" "${@:2}" 8>&-
}

# Make the cache dir usable: absolute, ours, mode 700, not a symlink.
hs_cache_dir() {
  local c="${BATONLY_CONTRACT_CACHE:-${HOME:-}/.cache/batonly-contract}"
  case "$c" in
    /*) ;;
    *) hs_log "cache dir '$c' is not an absolute path; not used"; return 1 ;;
  esac
  if [ -L "$c" ]; then hs_log "cache dir $c is a symlink; not used"; return 1; fi
  mkdir -p "$(dirname "$c")" || return 1
  [ -d "$c" ] || mkdir -m 700 "$c" || return 1
  [ -L "$c" ] && return 1
  if [ ! -O "$c" ]; then hs_log "cache dir $c is owned by another user; not used"; return 1; fi
  chmod 700 "$c" || return 1
  HS_CACHE="$c"
}

# Put a mirror into a known state before git touches it: its configuration is
# replaced (never read), and the parts git would act on that this script never
# creates are removed. Fails (the mirror is then deleted) if it is not a plain
# directory of ours.
hs_sanitize() {
  local m="$1" x
  [ -d "$m" ] && [ ! -L "$m" ] && [ -O "$m" ] || return 1
  for x in objects refs HEAD; do
    [ -L "$m/$x" ] && return 1
  done
  [ -d "$m/objects" ] && [ -d "$m/refs" ] || return 1
  rm -rf "$m/hooks" "$m/info" "$m/objects/info/alternates" "$m/objects/info/http-alternates" \
    "$m/commondir" "$m/config.worktree" "$m/worktrees" "$m/modules" "$m/gitdir" "$m/config.new" \
    "$m/branches" "$m/remotes" "$m/refs/replace" "$m/objects/info/commit-graph" "$m/objects/info/commit-graphs" \
    "$m/objects/pack/multi-pack-index" || return 1
  printf '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n' >"$m/config.new" || return 1
  mv -f "$m/config.new" "$m/config" || return 1
  printf 'ref: refs/heads/main\n' >"$m/HEAD" || return 1
}

# Bring the mirror at $1 up to date for $2 (a 40-hex sha or a ref name),
# fetching by HERMES_REPO's URL. Sets HS_COMMIT. Returns 2 when the network
# gave out (the mirror is fine), 1 for anything wrong with the mirror itself,
# a full disk included (remedy: rm -rf ~/.cache/batonly-contract/hermes.git).
hs_mirror_update() {
  local m="$1" ref="$2" sha
  # Sound before anything is added to it: a fetch into a damaged mirror
  # fails in ways that look like network trouble.
  hs_mgit "$m" fsck --connectivity-only --no-dangling >&2 || { hs_log "the mirror failed git fsck"; return 1; }
  if [[ "$ref" =~ ^[0-9a-fA-F]{40}$ ]]; then
    sha="$(printf '%s' "$ref" | tr 'A-F' 'a-f')"
    if hs_mgit "$m" cat-file -e "$sha^{commit}" 2>/dev/null; then
      hs_log "$sha is already in the mirror"
    else
      hs_net_git "fetch $sha into the mirror" -C "$m" fetch -q --depth 1 --no-tags "$HERMES_REPO" "$sha" || { [ "$HS_LAST_LOCAL" = 1 ] && return 1; return 2; }
    fi
  else
    hs_net_git "fetch $ref into the mirror" -C "$m" fetch -q --depth 1 --no-tags "$HERMES_REPO" "$ref" || { [ "$HS_LAST_LOCAL" = 1 ] && return 1; return 2; }
    sha="$(hs_mgit "$m" rev-parse "FETCH_HEAD^{commit}")" || return 1
  fi
  HS_COMMIT="$(hs_mgit "$m" rev-parse --verify "$sha^{commit}")" || return 1
  [ "$HS_COMMIT" = "$sha" ] || { hs_log "mirror has $HS_COMMIT, wanted $sha"; return 1; }
  hs_mgit "$m" update-ref "refs/batonly/$HS_COMMIT" "$HS_COMMIT" || return 1
  hs_log "checking the mirror (git fsck --connectivity-only)"
  hs_mgit "$m" fsck --connectivity-only --no-dangling >&2 || return 1
}

# Create or update the mirror, then make src from it. $1 = ref, $2 = src dir.
# Returns 0, 1 (the mirror path failed) or 2 (the network failed).
hs_from_mirror() {
  local ref="$1" src="$2" m tmp pass rc
  m="$HS_CACHE/hermes.git"
  # Leftovers of a killed run (we hold the lock, so nobody is using one).
  rm -rf "$HS_CACHE"/hermes.git.tmp.* 2>/dev/null || true
  for pass in 1 2; do
    if [ -e "$m" ] || [ -L "$m" ]; then
      hs_log "using mirror $m"
      if hs_sanitize "$m"; then
        rc=0; hs_mirror_update "$m" "$ref" || rc=$?
        # A network failure leaves a good mirror alone.
        [ "$rc" != 2 ] || return 2
        if [ "$rc" = 0 ] && hs_src_from_mirror "$m" "$src"; then return 0; fi
      fi
      hs_log "mirror failed its checks (pass $pass); deleting it"
      rm -rf "$m"
    else
      hs_log "no mirror yet; filling $m (the full shallow clone, once)"
      tmp="$HS_CACHE/hermes.git.tmp.$$"
      rm -rf "$tmp"
      rc=0
      { git init -q --bare "$tmp" && hs_sanitize "$tmp" && hs_mirror_update "$tmp" "$ref"; } || rc=$?
      if [ "$rc" != 0 ]; then rm -rf "$tmp"; [ "$rc" = 2 ] && return 2; return 1; fi
      mv "$tmp" "$m" || { rm -rf "$tmp"; return 1; }
      hs_src_from_mirror "$m" "$src" || return 1
      return 0
    fi
  done
  return 1
}

# PREFIX/src from the mirror: local, no network.
hs_src_from_mirror() {
  local m="$1" src="$2"
  GIT_NO_REPLACE_OBJECTS=1 git -C "$src" -c core.hooksPath=/dev/null -c core.commitGraph=false -c core.multiPackIndex=false fetch -q --depth 1 --no-tags "$m" "refs/batonly/$HS_COMMIT" 8>&- || return 1
  git -C "$src" checkout -q --detach FETCH_HEAD 8>&- || return 1
  [ "$(git -C "$src" rev-parse HEAD)" = "$HS_COMMIT" ] || return 1
}

# hermes_get_source <sha-or-ref> <src dir, already `git init`ed>
# Sets `commit` (the commit now checked out in the src dir).
hermes_get_source() {
  local ref="$1" src="$2" want="" rc
  [[ "$ref" =~ ^[0-9a-fA-F]{40}$ ]] && want="$(printf '%s' "$ref" | tr 'A-F' 'a-f')"
  HS_COMMIT=""
  if [ "$windows" != 1 ] && [ "${BATONLY_CONTRACT_NO_MIRROR:-}" != 1 ] && hs_cache_dir; then
    if hs_lock "$HS_CACHE"; then
      rc=0; hs_from_mirror "$ref" "$src" || rc=$?
      hs_unlock
      if [ "$rc" = 0 ]; then commit="$HS_COMMIT"; return 0; fi
      if [ "$rc" = 2 ]; then
        hs_log "the network failed; not repeating the transfer without the mirror"
        return 1
      fi
    else
      hs_log "could not get the mirror lock in time"
    fi
    hs_log "mirror path failed; falling back to a direct shallow fetch"
  fi
  # Direct: what the script did before, with retries.
  hs_net_git "fetch ${ref}" -C "$src" fetch -q --depth 1 origin "$ref" || return 1
  git -C "$src" checkout -q --detach FETCH_HEAD || return 1
  commit="$(git -C "$src" rev-parse HEAD)"
  if [ -n "$want" ] && [ "$commit" != "$want" ]; then
    hs_log "fetched $commit, wanted $want"; return 1
  fi
}
