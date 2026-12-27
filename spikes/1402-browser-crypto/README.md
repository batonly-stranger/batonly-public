# Spike #1402 (C1): Batonly's cryptography in real browsers

Throwaway proof code for the write-up in
[docs/spikes/1402-browser-crypto.md](../../docs/spikes/1402-browser-crypto.md).
Nothing here ships: the wasm crate is its own Cargo workspace, outside the
main one, and the page is never deployed.

- `wasm/`: `batonly-core`, unchanged, built for `wasm32-unknown-unknown`,
  with a JSON-in, JSON-out entry point. It runs the repo's test vectors and
  the split seal and open the page uses with WebCrypto keys. No
  wasm-bindgen: the only import is the page's `crypto.getRandomValues`.
- `page/`: the test page (`index.html`, `c1.js`) and the same checks for
  Node (`node-check.mjs`).
- `serve.py`: serves the page on 127.0.0.1 and writes each browser's
  results to `results/<label>.json`.
- `results/`: the results of 14 Dec 2026, one file per browser.
- `run.sh`: build, Node check, serve; `./run.sh headless` also runs
  headless Chrome and Firefox.
