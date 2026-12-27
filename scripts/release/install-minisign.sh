#!/usr/bin/env bash
# Put the pinned minisign on a Linux runner and print the folder that holds
# it (the only output on stdout), for the release workflows:
#
#   PATH="$(scripts/release/install-minisign.sh "${RUNNER_TEMP}/minisign"):${PATH}"
#
# The upstream 0.12 release for Linux (static binaries), checked against the
# SHA-256 committed here before it is unpacked. The same binary everywhere:
# apt's minisign is whatever version the image's mirror serves, and Ubuntu
# 22.04 has no package at all. The archive's own minisign signature was
# checked with the author's key when the checksum was pinned.
set -euo pipefail

readonly VERSION=0.12
readonly ASSET="minisign-${VERSION}-linux.tar.gz"
readonly ASSET_SUM=9a599b48ba6eb7b1e80f12f36b94ceca7c00b7a5173c95c3efc88d9822957e73

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[[ $# -eq 1 ]] || die "usage: $0 <dest-dir>"
dest="$1"

[[ "$(uname -s)" == Linux ]] || die "the pinned minisign release is for Linux (got $(uname -s))"
case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) die "no pinned minisign for $(uname -m)" ;;
esac

# Always a fresh copy: nothing left in dest by an earlier job is reused.
rm -rf "${dest}"
mkdir -p "${dest}"
curl -fsSL --retry 3 --proto '=https' -o "${dest}/${ASSET}" \
  "https://github.com/jedisct1/minisign/releases/download/${VERSION}/${ASSET}"
echo "${ASSET_SUM}  ${dest}/${ASSET}" | sha256sum -c - >&2
# (The upstream archive carries macOS extended-attribute headers GNU tar warns about.)
tar --warning=no-unknown-keyword -xzf "${dest}/${ASSET}" -C "${dest}" "minisign-linux/${arch}/minisign"
rm -f "${dest}/${ASSET}"

bin_dir="$(cd "${dest}/minisign-linux/${arch}" && pwd -P)"
"${bin_dir}/minisign" -v >&2
printf '%s\n' "${bin_dir}"
