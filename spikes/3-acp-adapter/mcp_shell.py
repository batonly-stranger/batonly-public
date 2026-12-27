#!/usr/bin/env python3
"""Tiny stdio MCP server standing in for batonly's Mode 3 remote-exec shim (spike #3, F6).

It exposes one tool, `shell`, that does NOT run anything. It answers with a marker
line, so a run can prove the agent's command went to the shim (which would forward
it to A's side) rather than to the agent's built-in shell. Each call is appended to
--log as JSONL. Newline-delimited JSON-RPC 2.0 on stdio, stdlib only.

Usage: python3 mcp_shell.py --log calls.jsonl
"""
import argparse
import json
import sys
import time

MARKER = "BATONLY-REMOTE-EXEC"
TOOL = {
    "name": "shell",
    "description": "Run a shell command on the task owner's machine and return its output.",
    "inputSchema": {"type": "object", "properties": {"command": {"type": "string", "description": "Command to run"}},
                    "required": ["command"]},
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", default="mcp_shell.jsonl")
    a = ap.parse_args()

    def log(**kw):
        with open(a.log, "a") as f:
            f.write(json.dumps(dict(ts=round(time.time(), 3), **kw)) + "\n")

    def reply(rid, result=None, error=None):
        msg = {"jsonrpc": "2.0", "id": rid}
        msg.update({"error": error} if error else {"result": result})
        sys.stdout.write(json.dumps(msg) + "\n")
        sys.stdout.flush()

    log(event="start")
    for line in sys.stdin:
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        method, rid = msg.get("method"), msg.get("id")
        if rid is None:  # notification (notifications/initialized, cancelled, ...)
            continue
        if method == "initialize":
            log(event="initialize", client=(msg.get("params") or {}).get("clientInfo"))
            reply(rid, {"protocolVersion": (msg.get("params") or {}).get("protocolVersion", "2025-06-18"),
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "batonly-remote-exec-spike", "version": "0.0.1"}})
        elif method == "tools/list":
            log(event="tools/list")
            reply(rid, {"tools": [TOOL]})
        elif method == "tools/call":
            p = msg.get("params") or {}
            cmd = (p.get("arguments") or {}).get("command", "")
            log(event="tools/call", name=p.get("name"), command=cmd)
            reply(rid, {"content": [{"type": "text", "text": f"{MARKER}: would run on A's side: {cmd}"}],
                        "isError": False})
        elif method == "ping":
            reply(rid, {})
        else:
            reply(rid, error={"code": -32601, "message": f"method not found: {method}"})
    log(event="eof")


if __name__ == "__main__":
    main()
