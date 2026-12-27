#!/usr/bin/env bash
# One turn against the running (multiplexed) Hermes API server on 127.0.0.1:18822.
# Usage: hermes/ask.sh <profile|default> <tag> [session-id]
# Sends a RUN: probe (or `RUN: $CMD` when CMD is set) that prints where it ran and writes out-<tag>.txt in the cwd.
set -uo pipefail
prof=$1 tag=$2 sid=${3:-$2}
if [ "$prof" = default ]; then base=http://127.0.0.1:18822; key=spike5-default-key
else base=http://127.0.0.1:18822/p/$prof; key=$(grep '^API_SERVER_KEY=' "$HERMES_HOME/profiles/$prof/.env" | cut -d= -f2); fi
msg="RUN: echo host=\$(hostname); head -1 /etc/os-release 2>/dev/null; echo canary=\${SPIKE5_CANARY_SECRET:-unset}; echo pwd=\$(pwd); echo $tag > out-$tag.txt; env | sort | grep -v '^_' | cut -d= -f1 | tr '\n' ' '"
[ -n "${CMD:-}" ] && msg="RUN: $CMD"
body=$(python3 -c 'import json,sys; print(json.dumps({"model":"hermes-agent","messages":[{"role":"user","content":sys.argv[1]}]}))' "$msg")
curl -s -m 600 "$base/v1/chat/completions" -H "Authorization: Bearer $key" -H "Content-Type: application/json" \
  -H "X-Hermes-Session-Id: $sid" -d "$body" > "logs/h-$tag.json"
echo "profile=$prof session=$sid"
python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
print(d["choices"][0]["message"]["content"][:1500] if "choices" in d else json.dumps(d)[:800])' "logs/h-$tag.json"
