#!/usr/bin/env bash
# One turn against the running OpenClaw gateway (run via ./with-env).
# Usage: openclaw/ask.sh <agent> <session-id> <tag> [extra openclaw agent args...]
# Sends a RUN: probe (or `RUN: $CMD` when CMD is set) that prints where it ran and writes a file named out-<tag>.txt.
set -uo pipefail
agent=$1 sid=$2 tag=$3; shift 3
msg="RUN: echo host=\$(hostname); head -1 /etc/os-release; echo canary=\${SPIKE5_CANARY_SECRET:-unset}; echo pwd=\$(pwd); echo $tag > out-$tag.txt; env | sort | grep -v '^_' | cut -d= -f1 | tr '\n' ' '"
[ -n "${CMD:-}" ] && msg="RUN: $CMD"
openclaw agent --agent "$agent" --session-id "$sid" -m "$msg" --json "$@" > "logs/oc-$tag.json" 2> "logs/oc-$tag.err"
echo "rc=$? agent=$agent session=$sid"
python3 - "logs/oc-$tag.json" <<'EOF'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print("no json:", e); sys.exit()
pl = d.get("payloads") or (d.get("result") or {}).get("payloads") or []
for p in pl:
    print((p.get("text") or "")[:1500])
EOF
