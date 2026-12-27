#!/usr/bin/env python3
"""Write the spike's OpenClaw config into $OPENCLAW_CONFIG_PATH.

Two agents on one gateway:
  main   -> sandbox off, tools run on B's machine (the Mac)
  shared -> sandbox mode "all", backend "ssh", target = A's sandbox (127.0.0.1:18820)
Usage: make-config.py [--shared-backend ssh|off] [--default-backend ssh|off]
"""
import argparse
import json
import os

p = argparse.ArgumentParser()
p.add_argument("--shared-backend", default="ssh", choices=["ssh", "off"])
p.add_argument("--default-backend", default="off", choices=["ssh", "off"])
a = p.parse_args()

S = os.environ["SPIKE5"]
st = f"{S}/.state"
ssh = {
    "target": "sandbox@127.0.0.1:18820",
    "command": f"{S}/bin/ssh",  # argv-logging shim; its -F is overridden by OpenClaw's own -F
    "workspaceRoot": "/home/sandbox/openclaw-sandboxes",
    "identityFile": f"{st}/id_ed25519",
    "knownHostsFile": f"{st}/known_hosts",
    "strictHostKeyChecking": True,
    "updateHostKeys": False,
}


def sandbox(kind):
    if kind == "off":
        return {"mode": "off"}
    return {"mode": "all", "backend": "ssh", "scope": "session", "workspaceAccess": "rw", "ssh": ssh}


cfg = {
    "gateway": {"mode": "local", "port": 18821, "bind": "loopback",
                "auth": {"mode": "token", "token": "spike5-local-token"}},
    "models": {"mode": "merge", "providers": {"fake": {
        "baseUrl": "http://127.0.0.1:18104/v1", "apiKey": "fake", "api": "openai-completions",
        "models": [{"id": "fake-model", "name": "Fake", "reasoning": False, "input": ["text"],
                    "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0},
                    "contextWindow": 128000, "maxTokens": 4096}]}}},
    "agents": {
        "ownership": "explicit",
        "defaults": {"model": {"primary": "fake/fake-model"}, "workspace": f"{st}/oc-ws-main",
                     "sandbox": sandbox(a.default_backend)},
        "entries": {
            "main": {"workspace": f"{st}/oc-ws-main"},
            "shared": {"workspace": f"{st}/oc-ws-shared", "sandbox": sandbox(a.shared_backend)},
        },
    },
}
os.makedirs(f"{st}/oc-ws-main", exist_ok=True)
os.makedirs(f"{st}/oc-ws-shared", exist_ok=True)
with open(os.environ["OPENCLAW_CONFIG_PATH"], "w") as f:
    json.dump(cfg, f, indent=2)
print("wrote", os.environ["OPENCLAW_CONFIG_PATH"], "shared:", a.shared_backend, "default:", a.default_backend)
