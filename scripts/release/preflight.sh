#!/usr/bin/env bash
# Read-only checks for a beta release (the 0.9.1 release runbook).
# Changes nothing: no commit, tag, push or workflow run.
#   preflight.sh compare [phase-ref]   R0: how release/beta differs from the phase tip
#   preflight.sh versions <ref> <X.Y.Z> R2: every file that carries the version says X.Y.Z
#   preflight.sh tag <vX.Y.Z>          R3: the tag's commit is on release/beta and not on main
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
REMOTE=origin
cmd="${1:-}"; shift || true

ws_version() { # ref -> workspace.package.version
  git show "$1:Cargo.toml" | awk '/^\[workspace.package\]/{p=1;next} /^\[/{p=0} p&&/^version *=/{gsub(/[" ]/,"",$0); sub(/version=/,"",$0); print; exit}'
}

case "$cmd" in
compare)
  phase="${1:-$REMOTE/feature/phase2b-guided-setup}"
  git fetch -q "$REMOTE"
  beta="$REMOTE/release/beta"
  echo "release/beta: $(git rev-parse --short=8 "$beta")  phase tip: $(git rev-parse --short=8 "$phase")"
  echo "merge base:   $(git rev-parse --short=8 "$(git merge-base "$beta" "$phase")")"
  echo "on the phase branch only: $(git rev-list --count "$beta..$phase") commits"
  echo "on release/beta only:     $(git rev-list --count "$phase..$beta") commits"
  echo "--- commits only on release/beta (the sync must keep their effect):"
  git log --oneline "$phase..$beta"
  echo "--- files that differ, outside crates/ apps/ docs/:"
  git diff --name-only "$beta" "$phase" | grep -Ev '^(crates|apps|docs)/' || true
  echo "--- version on release/beta: $(ws_version "$beta"); on the phase tip: $(ws_version "$phase")"
  ;;
versions)
  ref="${1:?ref}"; want="${2:?X.Y.Z}"; bad=0
  got=$(ws_version "$ref")
  [ "$got" = "$want" ] || { echo "Cargo.toml workspace version is $got, want $want"; bad=1; }
  pj=$(git show "$ref:apps/desktop/package.json" | sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' | head -1)
  [ "$pj" = "$want" ] || { echo "apps/desktop/package.json is $pj, want $want"; bad=1; }
  # Cargo.lock: every workspace crate (path dependency, no source) must say $want
  lock=$(git show "$ref:Cargo.lock" | awk -v w="$want" '
    /^\[\[package\]\]/{name="";ver="";src=0;next}
    /^name = /{gsub(/"/,"",$3);name=$3}
    /^version = /{gsub(/"/,"",$3);ver=$3}
    /^source = /{src=1}
    /^$/{ if(name ~ /^batonly/ && !src && ver!=w) print "  Cargo.lock " name " is " ver; name="" }
    END{ if(name ~ /^batonly/ && !src && ver!=w) print "  Cargo.lock " name " is " ver }')
  [ -z "$lock" ] || { echo "$lock"; bad=1; }
  [ $bad = 0 ] && echo "ok: version $want in Cargo.toml, Cargo.lock (batonly crates) and apps/desktop/package.json at $ref"
  exit $bad
  ;;
tag)
  tag="${1:?tag}"
  git fetch -q "$REMOTE" --tags
  c=$(git rev-parse "$tag^{commit}")
  on_beta=no; on_main=no
  git merge-base --is-ancestor "$c" "refs/remotes/$REMOTE/release/beta" && on_beta=yes
  git merge-base --is-ancestor "$c" "refs/remotes/$REMOTE/main" && on_main=yes
  echo "$tag -> $(git rev-parse --short=8 "$c"): on release/beta=$on_beta, on main=$on_main, Cargo.toml version=$(ws_version "$c")"
  [ "$on_beta" = yes ] && [ "$on_main" = no ] && [ "v$(ws_version "$c")" = "$tag" ] || { echo "NOT a valid beta tag"; exit 1; }
  echo "ok: a beta tag"
  ;;
*) sed -n '2,7p' "$0"; exit 2 ;;
esac
