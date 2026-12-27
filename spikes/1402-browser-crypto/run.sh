#!/usr/bin/env bash
# Spike #1402 (C1): build batonly-core for the browser, check it in Node,
# then serve the throwaway page for browsers to run. Nothing here ships.
#
#   ./run.sh            build, Node check, serve on http://localhost:8402
#   ./run.sh headless   also run headless Chrome and Firefox (macOS paths)
#
# Then open http://localhost:8402/page/?label=<name> in any other browser
# (an iOS simulator reaches the Mac's localhost). Each browser's results
# land in results/<name>.json. localhost is a secure context, which
# WebCrypto needs; from another device use an https tunnel instead.
set -euo pipefail
cd "$(dirname "$0")"
rustup target add wasm32-unknown-unknown >/dev/null
(cd wasm && cargo build --release)
node page/node-check.mjs
python3 -I serve.py 8402 &
SERVER=$!
trap 'kill $SERVER' EXIT
sleep 1
if [ "${1:-}" = headless ]; then
  tmp=$(mktemp -d)
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --headless=new \
    --user-data-dir="$tmp/chrome" --no-first-run \
    "http://localhost:8402/page/?label=chrome-desktop" >/dev/null 2>&1 &
  mkdir -p "$tmp/firefox"
  # Through `open`, so Firefox's content process gets its macOS sandbox.
  open -n -a Firefox --args --headless --no-remote --profile "$tmp/firefox" \
    "http://localhost:8402/page/?label=firefox-desktop"
  echo "headless Chrome and Firefox started; results/ fills in within a minute"
fi
echo "serving on http://localhost:8402/page/?label=<browser>; Ctrl-C to stop"
wait $SERVER
