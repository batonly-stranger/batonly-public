#!/usr/bin/env bash
# C4 (#1405) proof script: sample the disk used by each per-friend copy
# while a copies contract suite runs on a real runtime.
#
#   spikes/1405-copy-per-friend/sample-copy-disk.sh <contract sandbox dir> <out.tsv> [interval_s]
#
# The sandbox dir is the one the suite prints ("[contract] sandbox ...").
# Every interval it records, per copy found, its size in KiB:
#   Hermes:   .../batonly-shared/instances/hermes/rh-req-*   (the whole HERMES_HOME)
#   OpenClaw: .../batonly-shared/rh-req-*                    (the copy's workspace)
#             .../agents/rh-req-*                            (OpenClaw's per-agent state)
# and the whole sandbox. It stops when the sandbox is gone. Read-only:
# it only runs `du` and writes <out.tsv>. Shipped code never runs it.
set -uo pipefail   # no -e: a copy or the sandbox may vanish mid-sample
sb="${1:?sandbox dir}"; out="${2:?out.tsv}"; every="${3:-2}"
printf 'epoch\tkind\tpath\tkib\n' > "$out"
while [ -d "$sb" ]; do
  now=$(date +%s)
  while IFS= read -r d; do
    case "$d" in
      */instances/hermes/rh-req-*) k=hermes_home ;;
      */agents/rh-req-*) k=openclaw_agent_state ;;
      */batonly-shared/rh-req-*) k=openclaw_workspace ;;
      *) continue ;;
    esac
    s=$(du -sk "$d" 2>/dev/null | cut -f1) || continue
    [ -n "$s" ] && printf '%s\t%s\t%s\t%s\n' "$now" "$k" "${d#"$sb"/}" "$s" >> "$out"
  done < <(find "$sb" -maxdepth 8 -type d -name 'rh-req-*' -prune 2>/dev/null)
  s=$(du -sk "$sb" 2>/dev/null | cut -f1) || true
  [ -n "${s:-}" ] && printf '%s\tsandbox\t.\t%s\n' "$now" "$s" >> "$out"
  sleep "$every"
done
