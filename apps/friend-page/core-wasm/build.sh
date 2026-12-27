#!/usr/bin/env bash
# Build the protocol core for the friend's page (#1431, C30).
#
#   ./build.sh         the shipped build: ../src/lib/core/batonly_core.wasm
#   ./build.sh test    the test build, with the vector ops (feature
#                      test-vectors): browser-test/batonly_core_test.wasm
#
# Neither file is committed: the page's build runs this. The flags are set
# here, not in .cargo/config.toml, because an RUSTFLAGS in the environment
# would replace a config file's: getrandom's custom backend (the page's
# crypto.getRandomValues, src/abi.rs) and path remapping, so the output does
# not depend on where the repo or the cargo home is. Prints the file's
# SHA-256.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
mode=${1:-ship}
case "$mode" in
  ship) features=(); out="$here/../src/lib/core/batonly_core.wasm" ;;
  test) features=(--features test-vectors); out="$here/browser-test/batonly_core_test.wasm" ;;
  *) echo "usage: $0 [test]" >&2; exit 2 ;;
esac
cargo_home=${CARGO_HOME:-$HOME/.cargo}
flags=(
  --cfg 'getrandom_backend="custom"'
  "--remap-path-prefix=$root=/batonly"
  "--remap-path-prefix=$cargo_home=/cargo"
)
CARGO_ENCODED_RUSTFLAGS=$(IFS=$'\x1f'; printf '%s' "${flags[*]}")
export CARGO_ENCODED_RUSTFLAGS
unset RUSTFLAGS
cd "$root"
cargo build --locked -p batonly-core-wasm --target wasm32-unknown-unknown \
  --profile wasm-release ${features[@]+"${features[@]}"}
mkdir -p "$(dirname "$out")"
out="$(cd "$(dirname "$out")" && pwd)/$(basename "$out")"
cp "target/wasm32-unknown-unknown/wasm-release/batonly_core_wasm.wasm" "$out"
if command -v sha256sum >/dev/null; then sum=$(sha256sum "$out"); else sum=$(shasum -a 256 "$out"); fi
size=$(wc -c <"$out" | tr -d ' ')
echo "built $mode: ${out#"$root"/} ($size bytes) sha256 ${sum%% *}"
