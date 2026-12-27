#!/usr/bin/env bash
# A connector built in the release profile refuses `[runtime] kind = "fake"`
# whatever the environment says (#359, #810): the stand-in is not in the binary,
# and BATONLY_ALLOW_FAKE_RUNTIME=1 does not bring it back. Run it on the BUILT
# binary, so a build that switched debug assertions on from outside the
# manifests (CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS, RUSTFLAGS) fails here.
#
#   scripts/ci/check-release-refuses-fake.sh path/to/batonly-connector
#
# Exit 0: refused both ways, with the release message. Anything else: not.
set -uo pipefail
bin="${1:?usage: $0 path/to/batonly-connector}"
[ -x "$bin" ] || { echo "not an executable: $bin" >&2; exit 2; }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
chmod 700 "$tmp"
( umask 077; printf '[runtime]\nkind = "fake"\nreply = "hello"\n[[agents]]\nid = "research"\nskills = [{ id = "summarise" }]\n' > "$tmp/connector.toml" )
fail=0
# One start, at most 30 s: a connector that does NOT refuse would keep running.
# Prints the output, then the exit status ("timeout" when it had to be stopped).
start_once() {
  local log="$tmp/out.$1" pid i=0
  if [ "$1" = 1 ]; then
    BATONLY_ALLOW_FAKE_RUNTIME=1 "$bin" --data-dir "$tmp" --config "$tmp/connector.toml" > "$log" 2>&1 &
  else
    env -u BATONLY_ALLOW_FAKE_RUNTIME "$bin" --data-dir "$tmp" --config "$tmp/connector.toml" > "$log" 2>&1 &
  fi
  pid=$!
  while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 60 ]; do sleep 0.5; i=$((i + 1)); done
  if kill -0 "$pid" 2>/dev/null; then
    kill -- "$pid" 2>/dev/null; sleep 1; kill -9 -- "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    rc=timeout
  else
    wait "$pid"; rc=$?
  fi
  out="$(cat "$log")"
}
for allow in unset 1; do
  rc=0
  if [ "$allow" = 1 ]; then start_once 1; else start_once 0; fi
  if [ "$rc" = 0 ] || [ "$rc" = timeout ]; then
    echo "FAIL (opt-in $allow): the connector started with kind = \"fake\" ($rc)" >&2; fail=1
  elif ! printf '%s' "$out" | grep -q "is not available in a release build"; then
    echo "FAIL (opt-in $allow): exit $rc but not the release refusal:" >&2
    printf '%s\n' "$out" | tail -5 >&2; fail=1
  else
    echo "ok (opt-in $allow): refused, exit $rc"
  fi
done
exit "$fail"
