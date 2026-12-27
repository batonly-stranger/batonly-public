#!/usr/bin/env python3
"""Local stand-in for batonly's Mode 2 proxy: records which requests a runtime sends
to its "custom base URL", then refuses them with a non-retryable 400.

It logs method, path, model, header NAMES, and a coarse class of the auth header
(none / placeholder / anthropic-oauth-like / anthropic-key-like / other). It never logs
header values, so no credential is written anywhere.

Usage: python3 capture_gateway.py --port 18811 --log capture.jsonl
"""
import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ARGS = None


def auth_class(v):
    if v is None:
        return None
    v = v.strip()
    if v.lower().startswith("bearer"):
        v = v[6:].strip()
    if not v:
        return "placeholder(blank)"
    if v.startswith("sk-ant-oat"):
        return "anthropic-oauth-like"
    if v.startswith("sk-ant-"):
        return "anthropic-key-like"
    return f"other(len={len(v)})"


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _handle(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        try:
            model = json.loads(body).get("model")
        except Exception:  # noqa: BLE001
            model = None
        rec = {"ts": time.time(), "method": self.command, "path": self.path, "model": model,
               "header_names": sorted(k.lower() for k in self.headers.keys()),
               "authorization": auth_class(self.headers.get("Authorization")),
               "x-api-key": auth_class(self.headers.get("x-api-key")),
               "custom": {k: self.headers[k] for k in self.headers.keys() if k.lower().startswith("x-batonly")}}
        with open(ARGS.log, "a") as f:
            f.write(json.dumps(rec) + "\n")
        data = json.dumps({"type": "error", "error": {"type": "invalid_request_error",
                                                      "message": "batonly capture gateway: refused"}}).encode()
        self.send_response(400)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = _handle


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=18811)
    p.add_argument("--log", default="capture.jsonl")
    ARGS = p.parse_args()
    ThreadingHTTPServer(("127.0.0.1", ARGS.port), H).serve_forever()
