#!/bin/bash
# Install the pinned cargo-deny into the runner's tool cache and print the
# path of the binary (the only output on stdout).
#
#   CARGO_DENY="$(scripts/ci/install-cargo-deny.sh)"
#
# EmbarkStudios/cargo-deny-action is a Docker container action, which only
# runs on Linux runners. This installs the cargo-deny it bundled at the pinned
# v2.1.1 (0.20.2, from its Dockerfile) on Apple Silicon macOS, where the CI
# jobs that use it run.
#
# The binary is checked against its pinned checksum on every run, before it is
# first executed, whether it was just downloaded or was already in the cache
# (the tool cache can outlive a job). Callers run it by the printed path; the
# cache folder never goes on PATH.
set -euo pipefail

readonly VER=0.20.2
readonly ASSET="cargo-deny-${VER}-aarch64-apple-darwin.tar.gz"
readonly ASSET_SUM=fe67d82a10d8597a3549364cb733a3f9cc1bfff9031b7ae46384a9f2a72090c3
# The cargo-deny binary inside that archive.
readonly BIN_SUM=5f65c07c459c9514f0c97cc2e2fb6b120daef2d95aee31062cab4816cf027eb1

[[ "$(uname -s)-$(uname -m)" == Darwin-arm64 ]] || {
  echo "error: only Apple Silicon macOS has a pinned cargo-deny here (got $(uname -s) $(uname -m))" >&2
  exit 1
}

dest="${RUNNER_TOOL_CACHE:-${HOME}/.cache}/cargo-deny-${VER}"
bin="${dest}/cargo-deny"

verify() {
  if [[ ! -d "${dest}" || -L "${dest}" || ! -f "${bin}" || -L "${bin}" ]]; then
    return 1
  fi
  echo "${BIN_SUM}  ${bin}" | shasum -a 256 -c - >&2
}

if ! verify 2>/dev/null; then
  # Absent, incomplete or not the pinned binary: fetch the release again.
  tmp="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/cargo-deny.XXXXXX")"
  trap 'rm -rf "${tmp}"' EXIT
  curl -fsSL --retry 3 --proto '=https' -o "${tmp}/${ASSET}" \
    "https://github.com/EmbarkStudios/cargo-deny/releases/download/${VER}/${ASSET}"
  echo "${ASSET_SUM}  ${tmp}/${ASSET}" | shasum -a 256 -c - >&2
  rm -rf "${dest}"
  mkdir -p "${dest}"
  tar -xzf "${tmp}/${ASSET}" -C "${dest}" --strip-components=1
fi

# Every run, cached or fresh, before the first execution.
verify
"${bin}" --version >&2
printf '%s\n' "${bin}"
