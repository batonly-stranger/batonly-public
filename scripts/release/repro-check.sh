#!/usr/bin/env bash
# Reproducibility check (#264): build the release binaries of HEAD twice, each
# from a clean target dir and a checkout at a different path, and compare them.
# See docs/dev/reproducible-builds.md.
#
# Usage: scripts/release/repro-check.sh [--keep] <target> <work-dir>
#   <target>   a Rust target triple, e.g. x86_64-pc-windows-msvc, or
#              universal-apple-darwin (as for build.sh)
#   <work-dir> a new or empty directory; it gets the two checkouts, the shared
#              target dir and the two outputs (out-first, out-second). Keep
#              it short on Windows (C:/rc, say): MAX_PATH still bites some tools
#   --keep     keep the checkouts and the target dir afterwards (for
#              inspecting a difference); the outputs are always kept
#
# Written for Bash 3.2 or later. On Windows it runs under Git Bash (Git for
# Windows), the shell build.sh needs there, with the MSVC build tools and
# rustup installed; not under PowerShell, cmd or WSL (WSL builds for Linux).
#
# What it fixes, so that only the checkout path differs between the builds:
#   - the commit: both checkouts are `git worktree add --detach HEAD`, so
#     uncommitted changes are not built (a warning says so);
#   - SOURCE_DATE_EPOCH: HEAD's commit time unless already set, the same for
#     both builds;
#   - the target dir: <work-dir>/target for both, deleted before each build, so
#     the second build reuses nothing from the first;
#   - the toolchain (RUST_TOOLCHAIN or rust-toolchain.toml), --locked deps and
#     the path remapping: build.sh does those, as it does in a release.
# BATONLY_UPDATE_CHANNEL defaults to stable here (build.sh insists on one).
#
# Exit status: compare-builds.py's (0 identical, 1 different, 2 bad input), or
# non-zero with a message when a step fails before the comparison.
set -euo pipefail

die() { printf 'repro-check: %s\n' "$*" >&2; exit 2; }

keep=0
if [[ "${1:-}" == "--keep" ]]; then
  keep=1
  shift
fi
[[ $# -eq 2 ]] || die "usage: $0 [--keep] <target> <work-dir>"
target="$1"
work="$2"

here="$(cd "$(dirname "$0")" && pwd -P)"
repo="$(git -C "${here}" rev-parse --show-toplevel)"
compare="${here}/compare-builds.py"
[[ -f "${compare}" ]] || die "compare-builds.py is missing next to this script"

# A Python 3.9+ that actually runs: on Windows `python3` can be the Store stub.
py=""
for cand in python3 python; do
  if command -v "${cand}" >/dev/null 2>&1 &&
    "${cand}" -c 'import sys; sys.exit(sys.version_info < (3, 9))' >/dev/null 2>&1; then
    py="${cand}"
    break
  fi
done
[[ -n "${py}" ]] || die "needs Python 3.9 or later on PATH as python3 or python"

if [[ -e "${work}" ]]; then
  [[ -d "${work}" ]] || die "${work} exists and is not a directory"
  [[ -z "$(ls -A "${work}")" ]] || die "${work} is not empty; give a new or empty directory (nothing in it is deleted)"
fi
mkdir -p "${work}"
work="$(cd "${work}" && pwd -P)"
case "$(uname -s)" in
  # Git for Windows prints C:/... for the toplevel and Git Bash /c/...: use the
  # C:/... form for both, which git, cargo and the comparison all accept.
  MINGW* | MSYS* | CYGWIN*)
    work="$(cygpath -m "${work}")"
    repo="$(cygpath -m "${repo}")"
    ;;
esac
case "${work}/" in
  "${repo}/"*) die "the work dir must be outside the repository (${repo})" ;;
esac

head="$(git -C "${repo}" rev-parse HEAD)"
if [[ -n "$(git -C "${repo}" status --porcelain --untracked-files=no)" ]]; then
  printf 'repro-check: warning: the checkout has uncommitted changes; they are not built (HEAD %s is)\n' "${head}" >&2
fi
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "${repo}" log -1 --format=%ct HEAD)}"
export BATONLY_UPDATE_CHANNEL="${BATONLY_UPDATE_CHANNEL:-stable}"
export BATONLY_RELEASE_TARGET_DIR="${work}/target"

# Different lengths on purpose: a path that leaks into the bytes then also
# shifts everything after it, which is easier to spot.
first_src="${work}/a"
second_src="${work}/second-checkout-at-another-path"
added=()

# shellcheck disable=SC2329 # run by the trap
cleanup() {
  local w
  if [[ "${keep}" -eq 1 ]]; then
    printf 'repro-check: kept %s (checkouts and target dir); remove with git worktree remove --force\n' "${work}" >&2
    return
  fi
  for w in ${added[@]+"${added[@]}"}; do
    git -C "${repo}" worktree remove --force "${w}" >/dev/null 2>&1 || printf 'repro-check: could not remove the worktree %s\n' "${w}" >&2
  done
  rm -rf "${work}/target"
}
trap cleanup EXIT

build_once() {
  local src="$1" out="$2"
  git -C "${repo}" worktree add --detach "${src}" "${head}" >/dev/null
  added+=("${src}")
  # Clean state: nothing from an earlier build in the target dir.
  rm -rf "${BATONLY_RELEASE_TARGET_DIR}"
  [[ ! -e "${BATONLY_RELEASE_TARGET_DIR}" ]] || die "could not empty ${BATONLY_RELEASE_TARGET_DIR} (a process still holding files in it?)"
  printf '==> build of %s at %s\n' "${head}" "${src}"
  (cd "${src}" && scripts/release/build.sh "${target}" "${out}")
}

printf 'repro-check: %s, commit %s, SOURCE_DATE_EPOCH=%s, channel %s\n' \
  "${target}" "${head}" "${SOURCE_DATE_EPOCH}" "${BATONLY_UPDATE_CHANNEL}"
build_once "${first_src}" "${work}/out-first"
build_once "${second_src}" "${work}/out-second"

printf '==> comparing %s/out-first and %s/out-second\n' "${work}" "${work}"
set +e
"${py}" -I "${compare}" "${work}/out-first" "${work}/out-second"
rc=$?
set -e
exit "${rc}"
