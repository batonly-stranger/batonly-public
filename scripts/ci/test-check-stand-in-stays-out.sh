#!/usr/bin/env bash
# Tests of check-stand-in-stays-out.sh, on small made-up repositories.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
check="$here/check-stand-in-stays-out.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
marker='BATONLY-DEV-ONLY-STAND-IN'
n=0

fresh() {
  n=$((n + 1))
  r="$tmp/r$n"
  mkdir -p "$r/dev-tools/owner-stand-in" "$r/src" "$r/out"
  git -C "$r" init -q
  printf '// %s\n' "$marker" > "$r/dev-tools/owner-stand-in/a.mjs"
  printf 'hello\n' > "$r/src/page.html"
  printf 'built\n' > "$r/out/index.html"
}
run() { BATONLY_CHECK_ROOT="$r" "$check" "$@" >/dev/null 2>&1; }
expect_pass() { run "${@:2}" && echo "pass: $1" || { echo "FAIL (should pass): $1"; exit 1; }; }
expect_fail() { run "${@:2}" && { echo "FAIL (should fail): $1"; exit 1; } || echo "pass: $1"; }

fresh; expect_pass 'a clean repository' out
fresh; printf 'x\n' > "$r/dev-tools/owner-stand-in/b.mjs"; expect_fail 'a stand-in file without the marker' out
fresh; printf 'import "../dev-tools/owner-stand-in/a.mjs"\n' > "$r/src/page.js"; expect_fail 'a page that imports the stand-in' out
fresh; printf '%s\n' "$marker" > "$r/src/page.js"; expect_fail 'a file outside that carries the marker' out
fresh; printf 'COPY dev-tools/owner-stand-in /app\n' > "$r/Dockerfile"; expect_fail 'a build file that copies it' out
fresh; printf '// %s\n' "$marker" > "$r/out/leak.js"; expect_fail 'a build output with the marker' out
fresh; printf 'fetch("/owner-stand-in/events")\n' > "$r/out/leak.js"; expect_fail 'a build output naming the stand-in' out
fresh; expect_fail 'a build directory that does not exist' nope
fresh; rm -rf "$r/dev-tools"; expect_fail 'the stand-in directory missing'
fresh; expect_fail 'no arguments and no known output directory'
fresh; expect_pass 'source only, with nothing built' --source-only
fresh; printf '%s\n' "$marker" > "$r/src/page.js"; expect_fail 'source only still catches a source file' --source-only
fresh; expect_fail 'source only with a build directory' --source-only out
fresh; mkdir -p "$r/apps/desktop/dist"; printf 'ok\n' > "$r/apps/desktop/dist/index.html"; expect_pass 'no arguments, the known desktop output exists and is clean'
fresh; mkdir -p "$r/apps/desktop/dist"; printf '%s\n' "$marker" > "$r/apps/desktop/dist/a.js"; expect_fail 'no arguments, the known desktop output holds the marker'
fresh; mkdir -p "$r/apps/friend-page/dist/test"; printf 'ok\n' > "$r/apps/friend-page/dist/test/index.html"; expect_pass 'no arguments, the known friend page output exists and is clean'
fresh; mkdir -p "$r/apps/friend-page/dist/production"; printf '%s\n' "$marker" > "$r/apps/friend-page/dist/production/a.js"; expect_fail 'no arguments, the known friend page output holds the marker'
fresh; mkdir -p "$r/empty"; expect_fail 'an empty build directory' empty
fresh; (cd "$r" && BATONLY_CHECK_ROOT="$r" "$check" out >/dev/null 2>&1) && echo 'pass: a relative build directory from the caller' || { echo 'FAIL: relative build directory'; exit 1; }
fresh; printf 'x\n' > "$r/out/leak.js"; printf '%s\n' "$marker" >> "$r/out/leak.js"; (cd "$r/src" && BATONLY_CHECK_ROOT="$r" "$check" ../out >/dev/null 2>&1) && { echo 'FAIL: relative leak not caught'; exit 1; } || echo 'pass: a relative build directory with a leak fails'
echo 'all checks of the check passed'
