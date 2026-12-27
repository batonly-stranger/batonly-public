#!/usr/bin/env bash
# C4 (#1405): run the per-friend copies suites on real, pinned runtimes and
# measure what a copy costs. Write-up: docs/spikes/1405-copy-per-friend.md.
#
#   spikes/1405-copy-per-friend/run.sh [WORKDIR]
#
# WORKDIR (default: a new mktemp -d) gets OpenClaw (the pin in
# scripts/contract/versions.env, with its own Node), Hermes (the pinned
# commit, its own uv cache and Python), the cargo target dir, and the logs.
# The suites make their own sandboxes under $TMPDIR and delete them, and
# the OpenClaw suite uses OpenClaw's /tmp/openclaw read cache, as OpenClaw
# does. Nothing is installed globally; ~/.openclaw and ~/.hermes are never read or
# written (the install scripts refuse those paths). The suites use the
# repo's fake model, so no AI key is needed and nothing is spent.
#
# One suite at a time (the rule for builders: one heavy build or test at a
# time). The OpenClaw suite took about 7 minutes here (OpenClaw allows 30
# A2A requests a minute per peer).
# The disk sampler follows the first sandbox a suite prints: the main test,
# which makes the copies. Unix only: the copies are refused on Windows
# (per_requester_windows_acl), and the suites are Unix-gated.
#
# Delete WORKDIR afterwards; results worth keeping are copied into
# spikes/1405-copy-per-friend/results/ by hand.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
w="${1:-$(mktemp -d "${TMPDIR:-/tmp}/c4-rt.XXXX")}"
mkdir -p "$w"
echo "workdir: $w"

"$repo/scripts/contract/install-openclaw.sh" pinned "$w/openclaw" > "$w/oc-install.log" 2>&1
BATONLY_CONTRACT_NO_MIRROR=1 "$repo/scripts/contract/install-hermes.sh" pinned "$w/hermes" > "$w/h-install.log" 2>&1

export CARGO_TARGET_DIR="$w/target"
cd "$repo"

# Run one suite; while it runs, sample the copies' disk use in its sandbox.
suite() { # <name> <env var> <prefix> <test target>
  local name=$1 var=$2 prefix=$3 target=$4 log="$w/$1-test.log" sb=""
  ( set +e
    env "$var=$prefix" cargo test -p batonly-connector --test "$target" -- --nocapture --test-threads=1 > "$log" 2>&1
    echo "exit=$?" >> "$log" ) &
  local pid=$!
  until sb=$(grep -o 'sandbox /[^ ]*' "$log" 2>/dev/null | head -1 | cut -d' ' -f2) && [ -n "$sb" ]; do
    grep -q '^exit=' "$log" 2>/dev/null && break
    sleep 1
  done
  [ -n "$sb" ] && "$here/sample-copy-disk.sh" "$sb" "$w/$name-disk.tsv" 2
  wait "$pid" || true
  grep -E ': ok \(|FAIL|panicked|test result|^exit=' "$log" | sed 's/.*:: //' | cut -c1-300 || true
}

suite hermes-instances BATONLY_CONTRACT_HERMES "$w/hermes" contract_hermes_instances
suite hermes-served BATONLY_CONTRACT_HERMES "$w/hermes" contract_hermes_copies_served
suite openclaw-instances BATONLY_CONTRACT_OPENCLAW "$w/openclaw" contract_openclaw_instances

# Largest size seen per copy, by kind.
for f in "$w"/*-disk.tsv; do
  [ -f "$f" ] || continue
  echo "== $(basename "$f")"
  # The same shape as results/*-disk-max.tsv: kind, path, KiB.
  awk -F'\t' 'NR>1 { k=$2"\t"$3; if ($4>m[k]) m[k]=$4 } END { for (k in m) print k"\t"m[k] }' "$f" | sort
done
