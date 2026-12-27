#!/usr/bin/env bash
# Remove this job's own Cargo target folder at the end of a self-hosted macOS
# job (16 Dec 2026: the Mac test machine's free disk fell about 4.5 GB an hour, and the CI
# bot can't read the runner users' folders). Run as the last step of the job,
# `if: always()`, continue-on-error: it never fails the job.
#
# Only $GITHUB_WORKSPACE/target: none of these jobs sets CARGO_TARGET_DIR, so
# cargo builds there (a CARGO_TARGET_DIR in the runner's environment is printed
# and left alone). Never _work, the cargo registry or anything else. The folder
# is removed only when its real path (symlinks resolved) is exactly the real
# path of the workspace plus /target; an unset or empty workspace, a symlinked
# target, or any other real path is refused and printed. The free space of the
# workspace's volume (the data volume) is printed before and after.
set -u

ws="${GITHUB_WORKSPACE-}"
if [ -z "$ws" ] || [ ! -d "$ws" ]; then
  echo "::warning::clean-own-target: GITHUB_WORKSPACE is unset, empty or not a folder: nothing removed"
  exit 0
fi
real_ws="$(cd -- "$ws" && pwd -P)" || { echo "::warning::clean-own-target: cannot resolve the workspace: nothing removed"; exit 0; }
if [ -z "$real_ws" ] || [ "$real_ws" = "/" ]; then
  echo "::warning::clean-own-target: the workspace resolves to '$real_ws': nothing removed"
  exit 0
fi
echo "free space before (df -k, the workspace's volume):"
df -k "$real_ws" | tail -n 1
if [ -n "${CARGO_TARGET_DIR-}" ]; then
  echo "CARGO_TARGET_DIR is set by the runner (${CARGO_TARGET_DIR}): this job did not set it, so it is left alone"
fi
target="$real_ws/target"
if [ -L "$target" ]; then
  echo "::warning::clean-own-target: $target is a symlink: nothing removed"
  exit 0
fi
if [ ! -d "$target" ]; then
  echo "no $target: nothing to remove"
  exit 0
fi
real_target="$(cd -- "$target" && pwd -P)" || { echo "::warning::clean-own-target: cannot resolve $target: nothing removed"; exit 0; }
if [ -z "$real_target" ] || [ "$real_target" != "$real_ws/target" ]; then
  echo "::warning::clean-own-target: $target resolves to '$real_target', not $real_ws/target: nothing removed"
  exit 0
fi
du -sk -- "$real_target" 2>/dev/null | awk '{printf "removing %s (%.1f GB)\n", $2, $1/1048576}'
rm -rf -- "$real_target" || echo "::warning::clean-own-target: some of $real_target could not be removed"
echo "free space after:"
df -k "$real_ws" | tail -n 1
exit 0
