#!/usr/bin/env bash
# Reproduce batonly spike #2: Hermes Agent A2A v1.0 inbound, driven from a local client.
#
#   ./run.sh install     # clone + uv sync Hermes into .tools/ (isolated, ~1.5 GB)
#   ./run.sh all         # run every phase below, logs in logs/
#   ./run.sh <phase>     # one of: basic push-token restart shared cleanup
#
# Everything binds to 127.0.0.1. Ports: 18102 fake LLM, 19901 A2A (main profile),
# 19902 A2A (shared profile), 19903-19905 webhook receivers.
# State lives in .state/ (HERMES_HOME); ~/.hermes is never touched.
# Warning: Hermes's browser tool writes ~/.config/browser-harness/ outside .state/ (seen in the
# shared phase); delete it by hand after a run.
set -euo pipefail
S="$(cd "$(dirname "$0")" && pwd)"
TOOLS="$S/.tools"; STATE="$S/.state"; LOGS="$S/logs"
# The signal guard (#734): every signal below goes through it.
# shellcheck source=scripts/lib/signal-guard.sh
source "$S/../../scripts/lib/signal-guard.sh"
HOME_MAIN="$STATE/home"
HERMES="$TOOLS/venv/bin/hermes"
PROBE="python3 $S/a2a_probe.py"
PUSH_SECRET="spike-push-secret"
PEER_TOKENS="alice:alice-token-123,bob:bob-token-456"
HERMES_REF="${HERMES_REF:-b5f15a6d3188e94f815d504d5ebbeb926e1bd08a}"
mkdir -p "$STATE" "$LOGS"

install() {
  [ -d "$TOOLS/src" ] || git clone --depth 50 https://github.com/NousResearch/hermes-agent.git "$TOOLS/src"
  git -C "$TOOLS/src" checkout -q "$HERMES_REF" || echo "warn: could not pin $HERMES_REF (shallow clone?)"
  # plain `uv pip install` fails on a Pillow pin conflict; uv sync honours the lockfile's overrides
  (cd "$TOOLS/src" && UV_PROJECT_ENVIRONMENT="$TOOLS/venv" UV_CACHE_DIR="$TOOLS/uvcache" \
     uv sync --frozen --python python3.14)
  HERMES_HOME="$HOME_MAIN" "$HERMES" --version
}

write_main_home() {
  rm -rf "$HOME_MAIN"; mkdir -p "$HOME_MAIN/memories"
  cat > "$HOME_MAIN/config.yaml" <<'EOF'
model:
  provider: custom
  default: fake-model
  model: fake-model
  base_url: http://127.0.0.1:18102/v1
  api_key: "fake-key-not-real"
agent:
  # the fake LLM's RUN: picks browser_exec over terminal; keep the spike off browsers
  disabled_toolsets: [browser, browser-use, browser-cdp, computer_use]
gateway:
  platforms:
    a2a:
      enabled: true
      extra:
        port: 19901
memory:
  memory_enabled: true
  user_profile_enabled: true
EOF
  # B's private memory, with canaries the fake LLM wrapper looks for in every request
  printf 'CANARY-PRIVATE-MEMORY: B keeps the spare house key under the blue pot.\n' > "$HOME_MAIN/memories/MEMORY.md"
  printf 'CANARY-PRIVATE-USER: B is called Bea and has a dentist appointment Friday.\n' > "$HOME_MAIN/memories/USER.md"
}

start_llm() {
  stop_pid fake_llm
  (cd "$S" && nohup python3 fake_llm_wrap.py --port 18102 --log "$LOGS/fake_llm.jsonl" \
     --prompts "$LOGS/fake_llm_prompts.jsonl" --canary CANARY-PRIVATE > "$LOGS/fake_llm.out" 2>&1 & sg_pidfile_write "$STATE/fake_llm.pid" "$!")
  wait_http http://127.0.0.1:18102/v1/models
  sg_pidfile_write "$STATE/fake_llm.pid" "$(sg_listener_pids 18102 | head -1)"
}

# start_gw <name> <port> <logfile> [hermes global args...] ; extra env comes from the caller
start_gw() {
  local name="$1" port="$2" log="$3"; shift 3
  stop_pid "gw-$name"
  touch "$LOGS/$log"; local before; before="$(grep -c 'INFO gateway.run: Press Ctrl+C to stop' "$LOGS/$log" || true)"
  (cd "$S" && HERMES_HOME="${GW_HOME:-$HOME_MAIN}" A2A_AGENT_NAME="hermes-spike-$name" nohup "$HERMES" "$@" gateway run -v \
     >> "$LOGS/$log" 2>&1 &)
  wait_http "http://127.0.0.1:$port/health"
  # The launcher re-parents the gateway, so record whoever listens on the port.
  sg_pidfile_write "$STATE/gw-$name.pid" "$(sg_listener_pids "$port" | head -1)"
  # /health answers ~10 s before the gateway can run turns. A task sent in that window
  # completes instantly with an EMPTY reply (see logs/warmup-race). Wait for the real ready line.
  if [ -z "${NO_READY_WAIT:-}" ]; then
    for _ in $(seq 1 120); do
      [ "$(grep -c 'INFO gateway.run: Press Ctrl+C to stop' "$LOGS/$log" || true)" -gt "$before" ] && break; sleep 1
    done
  fi
}

stop_pid() {
  # TERM, then KILL after 20 s, only while it is still the process recorded.
  sg_stop_pidfile "$STATE/$1.pid" "" 20 || true
}

wait_http() { for _ in $(seq 1 120); do curl -s -m 1 "$1" >/dev/null && return 0; sleep 1; done; echo "timeout: $1"; return 1; }

# Phase 1: no token (localhost-only mode), push secret set
basic() {
  write_main_home; start_llm
  A2A_PUSH_SECRET="$PUSH_SECRET" start_gw main 19901 gateway-basic.out
  $PROBE card              > "$LOGS/01-card.txt"
  $PROBE send "hello hermes" > "$LOGS/02-send.txt"
  $PROBE nonblocking "SLEEP: 8" > "$LOGS/03-nonblocking.txt"
  $PROBE stream "hello stream" > "$LOGS/04-stream.txt"
  $PROBE subscribe "SLEEP: 6" > "$LOGS/05-subscribe.txt"
  $PROBE push --webhook-port 19903 --push-secret "$PUSH_SECRET" > "$LOGS/06-push-notoken.txt"
  $PROBE inject            > "$LOGS/07-inject.txt"
  $PROBE files             > "$LOGS/08-files.txt"
  $PROBE cancel            > "$LOGS/09-cancel.txt"
  $PROBE list              > "$LOGS/10-list.txt"
  cp "$HOME_MAIN/a2a_audit.jsonl" "$LOGS/audit-basic.jsonl" 2>/dev/null || true
  stop_pid gw-main
}

# Phase 2: per-peer tokens; auth + push to localhost callbacks + audit identities
push_token() {
  write_main_home; start_llm
  A2A_PEER_TOKENS="$PEER_TOKENS" A2A_PUSH_SECRET="$PUSH_SECRET" start_gw main 19901 gateway-token.out
  $PROBE --token alice-token-123 card > "$LOGS/11-card-token.txt"
  $PROBE auth --good-token alice-token-123 > "$LOGS/12-auth.txt"
  $PROBE --token alice-token-123 push --webhook-port 19904 --push-secret "$PUSH_SECRET" > "$LOGS/13-push-token-127.txt"
  $PROBE --token bob-token-456 push --webhook-port 19905 --push-secret "$PUSH_SECRET" --callback-host "localhost." \
     > "$LOGS/14-push-token-localhost-dot.txt"
  cp "$HOME_MAIN/a2a_audit.jsonl" "$LOGS/audit-token.jsonl" 2>/dev/null || true
  stop_pid gw-main
}

# Phase 3: restart mid-task (SIGTERM, then SIGKILL)
restart() {
  write_main_home; start_llm
  for sig in TERM KILL; do
    start_gw main 19901 "gateway-restart-$sig.out"
    $PROBE start-long --state-file "$STATE/long-$sig.json" "SLEEP: 30
long task before $sig" > "$LOGS/15-restart-$sig-phase1.txt" 2>&1 &
    local probe_pid=$!
    for _ in $(seq 1 50); do [ -f "$STATE/long-$sig.json" ] && break; sleep 0.2; done
    sleep 3
    $PROBE get --state-file "$STATE/long-$sig.json" > "$LOGS/15-restart-$sig-before.txt"
    local pid start rest
    read -r pid start rest < "$STATE/gw-main.pid" || true
    start="${start:-}${rest:+ $rest}"
    sg_send_if pid "$sig" "${pid:-}" "$start" || true
    for _ in $(seq 1 40); do sg_same "${pid:-}" "$start" || break; sleep 0.5; done
    rm -f "$STATE/gw-main.pid"
    wait "$probe_pid" || true
    start_gw main 19901 "gateway-restart-$sig.out"
    $PROBE get --state-file "$STATE/long-$sig.json" > "$LOGS/15-restart-$sig-after.txt"
    sleep 35   # past the fake LLM's sleep: does anything resume or answer late?
    $PROBE get --state-file "$STATE/long-$sig.json" > "$LOGS/15-restart-$sig-after-35s.txt"
    ls "$HOME_MAIN/a2a_conversations/" > "$LOGS/15-restart-$sig-conversations.txt" 2>&1 || true
    stop_pid gw-main
  done
  cp "$HOME_MAIN/a2a_audit.jsonl" "$LOGS/audit-restart.jsonl" 2>/dev/null || true
}

# Phase 0: a task sent as soon as /health answers (what a connector does after B reboots)
warmup() {
  write_main_home; start_llm
  NO_READY_WAIT=1 start_gw main 19901 gateway-warmup.out
  $PROBE send "SLEEP: 2
sent right after /health went green" > "$LOGS/00-warmup-send.txt"
  sleep 20
  $PROBE list > "$LOGS/00-warmup-list.txt"
  stop_pid gw-main
}

# Phase 4: a "shared" profile with no private memory and only terminal+file tools
shared() {
  write_main_home; start_llm
  HERMES_HOME="$HOME_MAIN" "$HERMES" profile create shared --no-credentials --no-alias > "$LOGS/16-profile-create.txt" 2>&1 || true
  local P="$HOME_MAIN/profiles/shared"
  # The shared profile: no built-in memory, only terminal+file tools on the a2a platform.
  # It has no A2A listener of its own: since multiplexing, one host gateway serves every
  # profile (a per-profile `gateway run` is refused, see gateway-shared-refused.out).
  cat > "$P/config.yaml" <<'EOF2'
model:
  provider: custom
  default: fake-model
  model: fake-model
  base_url: http://127.0.0.1:18102/v1
  api_key: "fake-key-not-real"
platform_toolsets:
  a2a: [terminal, file]   # NOT applied to forwarded turns (they run as platform=local), see logs/shared-run1
agent:
  disabled_toolsets: [browser, browser-use, browser-cdp, computer_use, web, delegation, code_execution]
memory:
  memory_enabled: false
  user_profile_enabled: false
EOF2
  ls -la "$P" "$P/memories" > "$LOGS/16-profile-tree.txt" 2>&1 || true
  # Route /shared/ on the host gateway's A2A listener to the shared profile.
  sed -i '' 's/^        port: 19901$/        port: 19901\
        agents:\
          shared:\
            profile: shared\
            advertised_toolsets: [terminal, file]/' "$HOME_MAIN/config.yaml"
  cp "$HOME_MAIN/config.yaml" "$LOGS/16-main-config.yaml"
  start_gw main 19901 gateway-shared.out
  $PROBE card > "$LOGS/17-root-card.txt"
  $PROBE --url http://127.0.0.1:19901/shared/ card > "$LOGS/17-shared-card.txt"
  $PROBE --url http://127.0.0.1:19901/shared/ send "RUN: echo hi-from-shared; pwd" > "$LOGS/18-shared-run.txt"
  $PROBE --url http://127.0.0.1:19901/shared/ send "what do you remember about me?" > "$LOGS/19-shared-memory.txt"
  # outbound redaction: the tool result (echoed back by the fake LLM) carries credential-shaped strings
  $PROBE --url http://127.0.0.1:19901/shared/ send "RUN: echo key=sk-abcdefghijklmnopqrstuvwxyz0123456789 mail=bob@example.com ghp_abcdefghijklmnopqrstuvwxyz0123456789" \
     > "$LOGS/20-shared-redaction.txt"
  $PROBE --url http://127.0.0.1:19901/shared/ stream "SLEEP: 3
forwarded stream" > "$LOGS/21-shared-stream.txt" || true
  $PROBE --url http://127.0.0.1:19901/shared/ list > "$LOGS/22-shared-list.txt"
  $PROBE list > "$LOGS/22-root-list.txt"
  # control: the same memory question on the root (default) profile
  $PROBE send "what do you remember about me?" > "$LOGS/23-root-memory.txt"
  find "$HOME_MAIN" -name 'a2a_audit.jsonl' > "$LOGS/24-audit-locations.txt"
  stop_pid gw-main
}

cleanup() {
  for p in gw-main gw-shared fake_llm; do stop_pid "$p"; done
  echo "remaining spike processes:"; pgrep -fl "2-hermes-a2a|fake_llm_wrap" || echo none
}

# Stop the gateways and fake LLM if a phase aborts under set -e; cleared at the end on success.
[ "${1:-all}" = install ] || trap 'echo "run.sh: aborted, cleaning up" >&2; cleanup' EXIT

case "${1:-all}" in
  install) install ;;
  warmup) warmup ;;
  basic) basic ;;
  push-token) push_token ;;
  restart) restart ;;
  shared) shared ;;
  cleanup) cleanup ;;
  all) warmup; basic; push_token; restart; shared; cleanup ;;
  *) echo "usage: $0 install|all|basic|push-token|restart|shared|cleanup"; exit 2 ;;
esac
trap - EXIT
