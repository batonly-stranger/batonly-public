#!/usr/bin/env bash
# Test-only features: `test-support` of batonly-client holds hooks for that
# crate's own integration tests (a fact held in memory only, a store read
# made to fail). It must never be on in what ships with the crate: the CLI
# and the desktop app.
#
# Two checks, both fail closed:
#   1. the resolved feature graph of each shipped package, over normal and
#      build edges on every target, does not turn the feature on;
#   2. no manifest, workflow, shell or JavaScript file names the feature,
#      except the crate's own declaration and its own dev-dependency on
#      itself (Rust sources name it in `cfg`s and are not looked at).
#
# The crate also refuses to compile with the feature in a release build
# (`compile_error!` in its lib.rs).
#
#   scripts/ci/check-test-features.sh

set -euo pipefail

cd "$(dirname "$0")/../.."

crate=batonly-client
feature=test-support
shipped=(batonly-cli batonly-desktop)

for pkg in "${shipped[@]}"; do
  tree=$(cargo tree --locked -p "$pkg" -e features,normal,build --target all --prefix none)
  # Fail closed if the output is not what this script expects.
  # (Here-strings, not pipes: `grep -q` leaving early must not fail a writer
  # under pipefail.)
  if ! grep -q "^$crate feature \"default\"" <<<"$tree"; then
    printf 'error: unexpected cargo tree output for %s (no %s in it)\n' "$pkg" "$crate" >&2
    exit 1
  fi
  if grep -q "^$crate feature \"$feature\"" <<<"$tree"; then
    printf 'error: %s builds %s with its "%s" feature on; it is for tests only\n' \
      "$pkg" "$crate" "$feature" >&2
    exit 1
  fi
  printf 'ok: %s does not turn on %s/%s\n' "$pkg" "$crate" "$feature"
done

# Where the feature may be named: its declaration and the crate's
# dev-dependency on itself (two lines of one file), and this script.
named=$(git grep -n -F -e "$feature" -- \
  '*.toml' '*.yml' '*.yaml' '*.json' '*.sh' '*.ps1' '*.mjs' '*.js' '*.ts' \
  ':!scripts/ci/check-test-features.sh' || true)
allowed="crates/$crate/Cargo.toml"
unexpected=$(grep -v "^$allowed:" <<<"$named" | grep -v '^$' || true)
if [ -n "$unexpected" ]; then
  printf 'error: "%s" is named outside %s:\n%s\n' "$feature" "$allowed" "$unexpected" >&2
  exit 1
fi
count=$(grep -c "^$allowed:" <<<"$named" || true)
if [ "$count" != 2 ]; then
  printf 'error: expected "%s" on 2 lines of %s (the declaration and the dev-dependency), found %s:\n%s\n' \
    "$feature" "$allowed" "$count" "$named" >&2
  exit 1
fi
if ! grep -q "^batonly-client = { path = \".\", features = \[.*\"$feature\".*\] }" "$allowed" \
  || ! grep -q "\"$feature\"" <<<"$(sed -n '/^\[dev-dependencies\]/,$p' "$allowed")"; then
  printf 'error: %s: "%s" must be turned on only by the dev-dependency of the crate on itself\n' \
    "$allowed" "$feature" >&2
  exit 1
fi
printf 'ok: "%s" is named only in %s (declaration and dev-dependency)\n' "$feature" "$allowed"
