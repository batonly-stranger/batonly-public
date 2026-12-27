#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
# Test the Hermes mirror and retry logic of install-hermes.sh without any
# network. The "upstream" is a local bare repo
# (BATONLY_CONTRACT_TEST=1 + BATONLY_CONTRACT_HERMES_REPO), `uv` is a stub,
# and a `git` wrapper on PATH fakes a flaky upstream.
#   scripts/contract/test-hermes-source.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
real_git="$(command -v git)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/home" "$T/work"
export HOME="$T/home"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid

# uv: only `sync` is used; make the launcher the script links.
cat >"$T/bin/uv" <<'UV'
#!/bin/sh
mkdir -p "$UV_PROJECT_ENVIRONMENT/bin" && : >"$UV_PROJECT_ENVIRONMENT/bin/hermes"
UV
# git: fail the first network call of kind $FLAKY_KIND (fetch|ls-remote).
cat >"$T/bin/git" <<WRAP
#!/bin/bash
if [ -n "\${FLAKY_KIND:-}" ] && [ ! -e "\$FLAKY_COUNT" ]; then
  hit=0; origin=0
  for a in "\$@"; do
    [ "\$a" = "\$FLAKY_KIND" ] && hit=1
    [ "\$a" = origin ] && origin=1
    case "\$a" in file://*) origin=1 ;; esac
  done
  if [ "\$hit" = 1 ] && { [ "\$FLAKY_KIND" = ls-remote ] || [ "\$origin" = 1 ]; }; then
    : >"\$FLAKY_COUNT"
    echo "\${FLAKY_MSG:-error: RPC failed; curl 92 HTTP/2 stream 1 was not closed cleanly: CANCEL (err 8)}" >&2
    exit 128
  fi
fi
exec "$real_git" "\$@"
WRAP
chmod +x "$T/bin/uv" "$T/bin/git"
export PATH="$T/bin:$PATH"

# Upstream: two commits on main.
up="$T/up.git"; seed="$T/seed"
"$real_git" init -q --bare -b main "$up"
"$real_git" init -q -b main "$seed"
echo one >"$seed/f"; "$real_git" -C "$seed" add f; "$real_git" -C "$seed" commit -q -m one
sha1="$("$real_git" -C "$seed" rev-parse HEAD)"
echo two >"$seed/f"; "$real_git" -C "$seed" commit -q -am two
sha2="$("$real_git" -C "$seed" rev-parse HEAD)"
"$real_git" -C "$seed" push -q "$up" main

export BATONLY_CONTRACT_TEST=1 BATONLY_CONTRACT_HERMES_REPO="file://$up"
export BATONLY_CONTRACT_BACKOFF=0 BATONLY_CONTRACT_LOCK_TIMEOUT=2 BATONLY_CONTRACT_FETCH_TRIES=3
fail=0; n=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1"; fail=1; }
# run <name> <ref>: install into a new prefix; log in $T/<name>.log.
run() {
  n=$((n + 1)); prefix="$T/work/p$n"; log="$T/run$n.log"
  "$here/install-hermes.sh" "$2" "$prefix" >"$log" 2>&1
}
has() { grep -q -- "$1" "$log"; }
newcache() { export BATONLY_CONTRACT_CACHE="$T/cache-$1"; }
installed() { [ "$(cat "$prefix/VERSION" 2>/dev/null)" = "$1" ] && [ -L "$prefix/bin/hermes" ]; }

# 1. First fill.
newcache a
if run fill "$sha1" && installed "$sha1" && has "filling" \
   && [ -d "$BATONLY_CONTRACT_CACHE/hermes.git" ] \
   && [ "$(stat -c %a "$BATONLY_CONTRACT_CACHE" 2>/dev/null || stat -f %Lp "$BATONLY_CONTRACT_CACHE")" = 700 ] \
   && ! compgen -G "$BATONLY_CONTRACT_CACHE/*tmp*" >/dev/null; then ok "first fill"; else bad "first fill"; cat "$log"; fi

# 2. Served from the mirror with the upstream gone.
mv "$up" "$up.away"
if run again "$sha1" && installed "$sha1" && has "already in the mirror"; then ok "second run from the mirror, upstream removed"; else bad "second run"; cat "$log"; fi

# 3. A new commit with the upstream gone: fails, and the mirror is kept.
if ! run offline "$sha2" && [ -d "$BATONLY_CONTRACT_CACHE/hermes.git" ] && has "attempt 1 failed" && ! has "deleting it" && ! has "falling back"; then ok "network failure keeps a good mirror"; else bad "network failure kept mirror"; cat "$log"; fi
mv "$up.away" "$up"

# 4. A branch name resolves and is checked out.
if run branch main && installed "$sha2"; then ok "branch name"; else bad "branch name"; cat "$log"; fi

# 5. Corrupt mirror: deleted and refilled once.
while IFS= read -r -d '' f; do chmod u+w "$f"; : >"$f"; done \
  < <(find "$BATONLY_CONTRACT_CACHE/hermes.git/objects" -type f ! -path '*/info/*' -print0)
if run corrupt "$sha2" && installed "$sha2" && has "deleting it"; then ok "corrupt mirror recovered"; else bad "corrupt mirror"; cat "$log"; fi
if "$real_git" -C "$BATONLY_CONTRACT_CACHE/hermes.git" fsck --connectivity-only >/dev/null 2>&1; then ok "mirror sound afterwards"; else bad "mirror unsound afterwards"; fi

# 6. The mirror's own configuration is not trusted (HS-01).
#    a. A URL rewrite in the mirror's config does not redirect the fetch.
other="$T/other.git"; oseed="$T/oseed"
"$real_git" init -q --bare -b main "$other"; "$real_git" init -q -b main "$oseed"
echo other >"$oseed/f"; "$real_git" -C "$oseed" add f; "$real_git" -C "$oseed" commit -q -m other
"$real_git" -C "$oseed" push -q "$other" main
othersha="$("$real_git" -C "$oseed" rev-parse HEAD)"
mir="$BATONLY_CONTRACT_CACHE/hermes.git"
"$real_git" -C "$mir" config "url.file://$other.insteadOf" "file://$up"
if run cfgurl main && installed "$sha2" && [ "$othersha" != "$sha2" ] \
   && ! grep -q insteadOf "$mir/config"; then ok "mirror config cannot redirect the fetch"; else bad "mirror config redirect"; cat "$log"; fi
#    b. A command setting, alternates and a hook in the mirror run nothing.
mark="$T/ran-marker"
"$real_git" -C "$mir" config core.alternateRefsCommand "touch $mark"
"$real_git" -C "$mir" config core.fsmonitor "touch $mark; true"
mkdir -p "$mir/hooks"; printf '#!/bin/sh\ntouch %s\n' "$mark" >"$mir/hooks/reference-transaction"; chmod +x "$mir/hooks/reference-transaction"
echo "$other/objects" >"$mir/objects/info/alternates"
if run cfgcmd "$sha1" && installed "$sha1" && [ ! -e "$mark" ] \
   && [ ! -e "$mir/hooks" ] && [ ! -e "$mir/objects/info/alternates" ] \
   && ! grep -q alternateRefsCommand "$mir/config"; then ok "mirror config, alternates and hooks are not acted on"; else bad "mirror auxiliary files acted on"; cat "$log"; fi
rm -f "$mark"
#    c. A plain file in place of the mirror, and a mirror that is a symlink.
rm -rf "$mir"; echo junk >"$mir"
if run filemirror "$sha1" && installed "$sha1" && [ -d "$mir" ]; then ok "file in place of the mirror replaced"; else bad "file in place of mirror"; cat "$log"; fi
rm -rf "$mir"; ln -s "$other" "$mir"
if run linkmirror "$sha1" && installed "$sha1" && [ -d "$mir" ] && [ ! -L "$mir" ]; then ok "symlinked mirror replaced"; else bad "symlinked mirror"; cat "$log"; fi
#    d. A relative cache path is not used.
n=$((n + 1)); prefix="$T/work/p$n"; log="$T/run$n.log"
if (cd "$T" && BATONLY_CONTRACT_CACHE=relcache "$here/install-hermes.sh" "$sha1" "$prefix" >"$log" 2>&1) && installed "$sha1" && has "not an absolute path" && [ ! -e "$T/relcache" ]; then
  ok "relative cache path refused"; else bad "relative cache path"; cat "$log"; fi

# 6e. Replace refs, commit graphs and similar in the mirror change nothing.
mir="$BATONLY_CONTRACT_CACHE/hermes.git"
"$real_git" -C "$mir" update-ref "refs/replace/$sha1" "$sha2" 2>/dev/null
mkdir -p "$mir/branches" "$mir/remotes"
if run replaceref "$sha1" && installed "$sha1" && [ ! -e "$mir/refs/replace" ] && [ ! -e "$mir/branches" ]; then ok "replace refs in the mirror ignored"; else bad "replace refs"; cat "$log"; fi

# 6f. Local trouble (a full disk) is not a network failure: the mirror is deleted
# and refilled, and the run succeeds.
export FLAKY_KIND=fetch FLAKY_COUNT="$T/flaky-disk" FLAKY_MSG="fatal: write error: No space left on device"
if run localerr "$sha2" && installed "$sha2" && has "local trouble" && has "deleting it" && ! has "not repeating"; then ok "local fetch trouble refills the mirror"; else bad "local trouble"; cat "$log"; fi
unset FLAKY_KIND FLAKY_COUNT FLAKY_MSG

# 7. Flaky fetch: first attempt fails with an HTTP/2 error, the second works over HTTP/1.1.
newcache b; export FLAKY_KIND=fetch FLAKY_COUNT="$T/flaky1"
if run flaky "$sha1" && installed "$sha1" && has "attempt 1/3 (HTTP/2" && has "attempt 2/3 (HTTP/1.1"; then ok "flaky fetch retried over HTTP/1.1"; else bad "flaky fetch"; cat "$log"; fi

# 8. Flaky ls-remote for `latest`.
newcache c; export FLAKY_KIND=ls-remote FLAKY_COUNT="$T/flaky2"
if run latest latest && installed "$sha2" && has "ls-remote HEAD: attempt 2/3"; then ok "latest: ls-remote retried"; else bad "latest ls-remote"; cat "$log"; fi
unset FLAKY_KIND FLAKY_COUNT

# 9. Lock contention: another holder; we time out, fall back, and leave no mirror.
newcache d; mkdir -p "$BATONLY_CONTRACT_CACHE"; chmod 700 "$BATONLY_CONTRACT_CACHE"
if command -v flock >/dev/null 2>&1; then
  # One process: open, lock, become sleep (the lock stays with that pid).
  bash -c 'exec 9>"$1"; flock -x 9; : >"$1.ready"; exec sleep 8' _ "$BATONLY_CONTRACT_CACHE/hermes.lock" & holder=$!
  for _ in 1 2 3 4 5 6 7 8 9 10; do [ -e "$BATONLY_CONTRACT_CACHE/hermes.lock.ready" ] && break; sleep 0.5; done
else
  sleep 8 & holder=$!
  ln -s "$holder" "$BATONLY_CONTRACT_CACHE/hermes.lock.link"
fi
if run locked "$sha1" && installed "$sha1" && has "could not get the mirror lock" && [ ! -d "$BATONLY_CONTRACT_CACHE/hermes.git" ]; then ok "lock contention falls back"; else bad "lock contention"; cat "$log"; fi
kill "$holder" 2>/dev/null; wait "$holder" 2>/dev/null
# A lock left by a dead holder is taken over (machines without flock) or free (flock).
if ! command -v flock >/dev/null 2>&1; then
  rm -f "$BATONLY_CONTRACT_CACHE/hermes.lock.link"; ln -s 999999 "$BATONLY_CONTRACT_CACHE/hermes.lock.link"
fi
if run afterlock "$sha1" && installed "$sha1" && [ -d "$BATONLY_CONTRACT_CACHE/hermes.git" ]; then ok "lock free after the holder ended"; else bad "stale lock"; cat "$log"; fi
if [ ! -L "$BATONLY_CONTRACT_CACHE/hermes.lock.link" ]; then ok "lock released"; else bad "lock left behind"; fi

# 10. Fallbacks: cache dir a symlink; mirror disabled.
mkdir -p "$T/real"; ln -s "$T/real" "$T/linkcache"; export BATONLY_CONTRACT_CACHE="$T/linkcache"
if run symlink "$sha1" && installed "$sha1" && has "symlink" && [ -z "$(ls "$T/real")" ]; then ok "symlink cache refused, direct fetch"; else bad "symlink cache"; cat "$log"; fi
newcache e
if BATONLY_CONTRACT_NO_MIRROR=1 run nomirror "$sha1" && installed "$sha1" && [ ! -e "$BATONLY_CONTRACT_CACHE" ]; then ok "mirror disabled"; else bad "mirror disabled"; cat "$log"; fi

# 11. The override is ignored without BATONLY_CONTRACT_TEST=1 (the real URL
# would be used; stop before any network by making git fail at once).
if (unset BATONLY_CONTRACT_TEST; source "$here/versions.env"; source "$here/hermes-source.sh"; [ "$HERMES_REPO" = "https://github.com/NousResearch/hermes-agent.git" ]); then ok "repo override needs BATONLY_CONTRACT_TEST=1"; else bad "override honoured without the test flag"; fi

if (export BATONLY_CONTRACT_TEST=1 BATONLY_CONTRACT_HERMES_REPO=https://example.invalid/x.git; source "$here/versions.env"; source "$here/hermes-source.sh" 2>/dev/null; [ "$HERMES_REPO" = "https://github.com/NousResearch/hermes-agent.git" ]); then ok "repo override refused for a non-local URL"; else bad "override honoured for a URL"; fi

[ "$fail" = 0 ] && echo "hermes source: all ok"
exit "$fail"
