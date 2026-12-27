#!/usr/bin/env bash
# Licence boundary (#327): no workspace crate other than batonly-relay itself
# may have the relay server in its normal or build dependency graph. The relay
# server is under the Business Source License 1.1 (AGPL-3.0-only four years
# after each version is published); the apps stay Apache-2.0 and use
# batonly-relay-client instead. A dev-dependency (an in-process relay for
# end-to-end tests) is fine: it never ships in an app.
#
# The check walks the resolved graph, so a crate that pulls the relay in
# through another crate fails too. All targets and all features count.
#
#   scripts/ci/check-relay-deps.sh

set -euo pipefail

cd "$(dirname "$0")/../.."

# The inverted tree of batonly-relay over normal and build edges only: depth 0
# is batonly-relay itself, every deeper line is a crate that depends on it.
tree=$(cargo tree --locked --workspace -e normal,build --target all --all-features \
  -i batonly-relay --prefix depth --format '{p}')

# Fail closed if the output is not what this script expects.
if ! printf '%s\n' "$tree" | grep -q '^0batonly-relay v'; then
  printf 'error: unexpected cargo tree output:\n%s\n' "$tree" >&2
  exit 1
fi
dependents=$(printf '%s\n' "$tree" | grep -Ev '^0' || true)
if [ -n "$dependents" ]; then
  printf 'error: these crates take batonly-relay as a normal or build dependency\n' >&2
  printf '(depth, then crate; use batonly-relay-client, or a dev-dependency for tests):\n' >&2
  printf '%s\n' "$dependents" >&2
  exit 1
fi
printf 'ok: only batonly-relay depends on batonly-relay outside dev-dependencies\n'
