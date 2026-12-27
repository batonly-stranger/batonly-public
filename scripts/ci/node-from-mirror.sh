#!/usr/bin/env bash
# Node from the CI bot's local mirror, for the self-hosted Apple Silicon Macs.
#
# The Mac job hooks delete _work/_tool after every job, so every Node job
# downloaded Node again from github.com, which sometimes stalls (#1594).
# The mirror (http://127.0.0.1:8099, nodejs.org dist layout, this Mac only)
# holds one file, node-v${NODE_VERSION}-darwin-arm64.tar.gz, at
# ${MIRROR}/v${NODE_VERSION}/ (the layout of nodejs.org/dist, from the root).
#
# actions/setup-node verifies nothing it downloads, and with an exact version
# it ignores its `mirror` input (it takes the github.com manifest first), so
# this is a plain curl. The mirror is NOT trusted: the file is checked against
# NODE_SHA256, pinned in ci.yml, before anything is unpacked. Any failure
# exits non-zero and the workflow falls through to the github.com setup-node
# tries. A missing mirror costs one failed connect.
#
# Inputs (environment): NODE_VERSION, NODE_SHA256 (64 hex), optional
# MIRROR (default http://127.0.0.1:8099), RUNNER_TOOL_CACHE, RUNNER_TEMP,
# GITHUB_PATH.
set -euo pipefail

: "${NODE_VERSION:?}" "${NODE_SHA256:?}" "${RUNNER_TOOL_CACHE:?}" "${RUNNER_TEMP:?}"
mirror="${MIRROR:-http://127.0.0.1:8099}"

if ! [[ "${NODE_SHA256}" =~ ^[0-9a-f]{64}$ ]]; then
  echo "NODE_SHA256 is not a 64-digit lowercase hex value; not using the mirror" >&2
  exit 1
fi

file="node-v${NODE_VERSION}-darwin-arm64.tar.gz"
work="$(mktemp -d "${RUNNER_TEMP}/node-mirror.XXXXXX")"
trap 'rm -rf "${work}"' EXIT

# No --location: a redirect is not followed (its body then fails the sha256 check).
curl --fail --silent --show-error --connect-timeout 2 --max-time 120 \
  --output "${work}/${file}" "${mirror}/v${NODE_VERSION}/${file}"

actual="$(shasum -a 256 "${work}/${file}" | cut -d' ' -f1)"
if [ "${actual}" != "${NODE_SHA256}" ]; then
  echo "sha256 mismatch for ${file}: got ${actual}, pinned ${NODE_SHA256}" >&2
  exit 1
fi

# Same layout setup-node uses: <tool cache>/node/<version>/<arch>.
dest="${RUNNER_TOOL_CACHE}/node/${NODE_VERSION}/arm64"
rm -rf "${dest}"
mkdir -p "${dest}"
tar -xzf "${work}/${file}" -C "${dest}" --strip-components=1
got="$("${dest}/bin/node" --version)"
if [ "${got}" != "v${NODE_VERSION}" ]; then
  echo "unpacked node says ${got}, wanted v${NODE_VERSION}" >&2
  rm -rf "${dest}"
  exit 1
fi
echo "${dest}/bin" >> "${GITHUB_PATH}"
echo "Node ${got} from the local mirror, sha256 ${actual} matches the pin"
