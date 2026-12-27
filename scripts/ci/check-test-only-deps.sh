#!/usr/bin/env bash
# Test-only crates (#438): no workspace crate may have one of them in its
# normal or build dependency graph, on any target. They hold what must never
# ship: batonly-winjob has the Win32 calls (`unsafe`) of the contract tests'
# process cleanup on Windows. A dev-dependency is what they are for.
#
# The check walks the resolved graph, so a crate that pulls one in through
# another crate fails too. All targets and all features count.
#
#   scripts/ci/check-test-only-deps.sh

set -euo pipefail

cd "$(dirname "$0")/../.."

test_only=(batonly-winjob)

for crate in "${test_only[@]}"; do
  # The inverted tree of the crate over normal and build edges only: depth 0
  # is the crate itself, every deeper line is a crate that depends on it.
  tree=$(cargo tree --locked --workspace -e normal,build --target all --all-features \
    -i "$crate" --prefix depth --format '{p}')

  # Fail closed if the output is not what this script expects.
  if ! printf '%s\n' "$tree" | grep -q "^0$crate v"; then
    printf 'error: unexpected cargo tree output for %s:\n%s\n' "$crate" "$tree" >&2
    exit 1
  fi
  dependents=$(printf '%s\n' "$tree" | grep -Ev '^0' || true)
  if [ -n "$dependents" ]; then
    printf 'error: these crates take %s as a normal or build dependency\n' "$crate" >&2
    printf '(depth, then crate; it is test support only: make it a dev-dependency):\n' >&2
    printf '%s\n' "$dependents" >&2
    exit 1
  fi
  printf 'ok: %s is in no normal or build dependency graph\n' "$crate"
done
