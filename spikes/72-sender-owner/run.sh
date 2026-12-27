#!/usr/bin/env bash
# senderIsOwner spike (#72): can an A2A peer ever be treated as OpenClaw's owner?
# Uses the isolated OpenClaw of scripts/openclaw-it (spike #1's .tools/, its own
# .state/, 127.0.0.1 only; ~/.openclaw is never touched).
#
#   ./run.sh        setup, start, three probe rounds, stop
#
# Rounds (results appended to evidence/probe-results.jsonl):
#   1. deny-runtime-fs-only: the shared agent denies only group:runtime and
#      group:fs, so owner-only tools are not removed by the deny list;
#   2. control-ownerAllowFrom-a2a-p1: plus commands.ownerAllowFrom ["a2a:p1"],
#      the one setting that makes the peer an owner (the lockdown refuses
#      `commands`);
#   3. template-deny: the Phase 1 template's deny list, no `commands`.
set -euo pipefail
SPIKE="$(cd "$(dirname "$0")" && pwd)"
IT="$SPIKE/../../scripts/openclaw-it"
source "$IT/env.sh"
# shellcheck source=scripts/lib/signal-guard.sh
source "$SPIKE/../../scripts/lib/signal-guard.sh"
OUT="$SPIKE/evidence/probe-results.jsonl"
TOKEN="tok-p1-$(openssl rand -hex 12)"

cleanup() {
  "$IT/run.sh" stop-gw || true
  # Through the signal guard (#734): only while it is still the process we started.
  sg_stop "${LLM_PID:-}" owner_llm 5 || true
}
trap cleanup EXIT

"$IT/run.sh" install
"$IT/run.sh" setup
python3 "$SPIKE/owner_llm.py" --port "$IT_LLM_PORT" --log "$LOGS/owner_llm.jsonl" \
  --tools-log "$LOGS/owner_tools.jsonl" > "$LOGS/owner_llm.out" 2>&1 &
LLM_PID=$!
"$IT/run.sh" start-gw

mkdir -p "$STATE/batonly-shared/shared"
patch() { printf '%s' "$1" > "$STATE/patch.json"; "$OC" config patch --file "$STATE/patch.json" "${@:2}"; }

WS="$(cd "$STATE/batonly-shared/shared" && pwd -P)"
patch "{\"agents\":{\"entries\":{\"shared\":{\"workspace\":\"$WS\",\"tools\":{\"deny\":[\"group:runtime\",\"group:fs\"]}}}},
        \"bindings\":[{\"agentId\":\"shared\",\"match\":{\"channel\":\"a2a\",\"accountId\":\"*\"}}],
        \"channels\":{\"a2a\":{\"enabled\":true,\"replyTimeoutMs\":5000,\"exposeAgents\":[\"shared\"],
                               \"peers\":{\"p1\":{\"token\":\"$TOKEN\"}}}}}" \
  --replace-path agents.entries.shared --replace-path channels.a2a
sleep 20

ALL=cron-list,cron-add,gateway-config-get,gateway-config-patch,nodes-status,search-owner-tools,dispatch-gateway,dispatch-gateway-a2a,dispatch-automations-list,dispatch-automations-add,openclaw-read-config,dispatch-file-fetch,dispatch-dir-list,sessions-reset-other,sessions-stop-main,sessions-assign-owner-main
python3 "$SPIKE/probe.py" "$IT_GATEWAY_URL" "$TOKEN" deny-runtime-fs-only "$OUT" "$ALL"

"$OC" config set commands.ownerAllowFrom '["a2a:p1"]' --strict-json
sleep 10
python3 "$SPIKE/probe.py" "$IT_GATEWAY_URL" "$TOKEN" control-ownerAllowFrom-a2a-p1 "$OUT" \
  dispatch-gateway-a2a,openclaw-read-config,dispatch-automations-add

"$OC" config unset commands
"$OC" config set agents.entries.shared.tools.deny \
  '["group:runtime","group:fs","group:automation","group:nodes","cron","gateway","nodes"]' --strict-json
sleep 10
python3 "$SPIKE/probe.py" "$IT_GATEWAY_URL" "$TOKEN" template-deny "$OUT" \
  search-owner-tools,dispatch-gateway-a2a,dispatch-automations-list,openclaw-read-config,dispatch-file-fetch,dispatch-dir-list

"$OC" cron list --json > "$LOGS/cron-after.json"
echo "cron jobs after the probes: $(python3 -c 'import json,sys; print([j["name"] for j in json.load(open(sys.argv[1]))["jobs"]])' "$LOGS/cron-after.json")"
