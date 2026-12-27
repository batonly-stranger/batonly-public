#!/usr/bin/env python3
"""Spike #1402: serve the throwaway page on 127.0.0.1 and keep each
browser's results in results/<label>.json. Throwaway; never deployed.

Usage: python3 -I serve.py [port]   (from this folder; default port 8402)
Open http://localhost:<port>/page/?label=<browser-name> in the browser.
localhost is a secure context, which WebCrypto needs.
"""
import json
import pathlib
import re
import sys
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parent
RESULTS = ROOT / "results"


class Handler(SimpleHTTPRequestHandler):
    extensions_map = {**SimpleHTTPRequestHandler.extensions_map, ".wasm": "application/wasm", ".js": "text/javascript", ".mjs": "text/javascript"}

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def do_POST(self):
        if self.path != "/result":
            self.send_error(404)
            return
        n = int(self.headers.get("content-length", "0"))
        if n > 1_000_000:
            self.send_error(413)
            return
        data = json.loads(self.rfile.read(n))
        label = re.sub(r"[^a-z0-9.-]", "-", str(data.get("label", "unlabelled")).lower())[:60]
        RESULTS.mkdir(exist_ok=True)
        (RESULTS / f"{label}.json").write_text(json.dumps(data, indent=2) + "\n")
        failed = sum(1 for r in data.get("results", []) if not r.get("ok"))
        print(f"result: {label}: {failed} failed of {len(data.get('results', []))}", flush=True)
        self.send_response(204)
        self.end_headers()


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8402
    ThreadingHTTPServer(("127.0.0.1", port), partial(Handler, directory=str(ROOT))).serve_forever()
