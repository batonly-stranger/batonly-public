#!/usr/bin/env bash
# The owner stand-in (dev-tools/owner-stand-in, Phase 2D C66) is a development and
# test tool. It must never be part of a released page or app. Three things fail:
#
#   1. a file of the stand-in without its marker (BATONLY-DEV-ONLY-STAND-IN on its
#      own line of text), because the marker is how a built page is checked;
#   2. any file outside the stand-in, apart from the few allowed below, that
#      names the marker or the directory: a page, an app, a manifest, a build
#      file or a Dockerfile that reaches for it;
#   3. a build output that holds the marker or the directory's name. Pass each
#      release build's output directory as an argument; the CI job that builds
#      the desktop front end passes apps/desktop/dist, and the friend page job
#      (C29) passes apps/friend-page/dist/test and apps/friend-page/dist/production
#      (the test deploy checks its own build the same way). A directory that does not
#      exist is an error, not a pass. With no argument the known app outputs
#      are looked for, and if none exists the check FAILS: it never reports
#      success without having looked at a shipped file.
#
#   scripts/ci/check-stand-in-stays-out.sh BUILD_DIR...
#   scripts/ci/check-stand-in-stays-out.sh --source-only   (parts 1 and 2 only,
#       for a job that builds nothing; says so and never claims the output is clean)
#
# Relative BUILD_DIR arguments are taken from the caller's directory.
#
# BATONLY_CHECK_ROOT (tests only) sets the repository root.

set -euo pipefail

root="${BATONLY_CHECK_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"

source_only=0
args=()
for a in "$@"; do
  if [ "$a" = "--source-only" ]; then
    source_only=1
  elif [ -d "$a" ]; then
    args+=("$(cd "$a" && pwd)") # absolute, before we change directory
  else
    args+=("$a") # missing: reported below
  fi
done
set -- ${args[@]+"${args[@]}"}
cd "$root"

marker='BATONLY-DEV-ONLY-STAND-IN'
dir='dev-tools/owner-stand-in'
name='owner-stand-in'
fail=0

err() { printf 'error: %s\n' "$*" >&2; fail=1; }

# 1. Every file of the stand-in carries the marker.
if [ ! -d "$dir" ]; then
  err "$dir is missing"
else
  while IFS= read -r -d '' f; do
    grep -qF "$marker" "$f" || err "$f has no $marker marker"
  done < <(find "$dir" -type f -not -path '*/node_modules/*' -print0)
fi

# 2. Nothing outside the stand-in reaches for it. The allowed files are this
#    check, its test and the workflow that runs them.
allowed=(
  "$dir/"
  scripts/ci/check-stand-in-stays-out.sh
  scripts/ci/test-check-stand-in-stays-out.sh
  .github/workflows/ci.yml
)
while IFS= read -r f; do
  ok=0
  for a in "${allowed[@]}"; do
    case "$f" in "$a"*) ok=1 ;; esac
  done
  [ "$ok" = 1 ] || err "$f names the owner stand-in (a development tool that never ships)"
done < <(git grep --untracked -I -l -F -e "$marker" -e "$name" 2>/dev/null || true)

# 3. Build outputs.
if [ "$source_only" = 1 ]; then
  if [ "$#" -gt 0 ]; then err "--source-only takes no build directory"; fi
  if [ "$fail" -ne 0 ]; then exit 1; fi
  printf 'ok: no source file reaches for the owner stand-in (source only: no build output was looked at)\n'
  exit 0
fi
if [ "$#" -gt 0 ]; then
  outputs=("$@")
else
  outputs=()
  for d in apps/desktop/dist apps/friend-page/dist/test apps/friend-page/dist/production target/release/bundle; do
    [ -d "$d" ] && outputs+=("$d")
  done
  if [ "${#outputs[@]}" -eq 0 ]; then
    err "no build output to look at (apps/desktop/dist, apps/friend-page/dist/test, apps/friend-page/dist/production, target/release/bundle): pass a build directory, or --source-only"
  fi
fi
for d in ${outputs[@]+"${outputs[@]}"}; do
  if [ ! -d "$d" ]; then
    err "build output $d does not exist (a check that looks at nothing proves nothing)"
    continue
  fi
  if [ -z "$(find "$d" -type f -print -quit)" ]; then
    err "build output $d holds no files"
    continue
  fi
  hits=$(grep -rlF --binary-files=text -e "$marker" -e "$name" "$d" 2>/dev/null || true)
  if [ -n "$hits" ]; then
    err "build output $d holds the owner stand-in:"
    printf '%s\n' "$hits" >&2
  else
    printf 'ok: %s holds no trace of the owner stand-in\n' "$d"
  fi
done

if [ "$fail" -ne 0 ]; then exit 1; fi
printf 'ok: the owner stand-in stays out of everything that ships\n'
