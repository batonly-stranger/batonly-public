#!/usr/bin/env bash
# Reproduce spike #1: OpenClaw A2A channel driven from a local client.
#   ./run.sh install   portable Node 24 + openclaw into .tools/ (isolated)
#   ./run.sh setup     write config + workspaces into .state/
#   ./run.sh start     start fake LLM (:18101) and gateway (:18801)
#   ./run.sh test      run a2a_probe.py against the running gateway
#   ./run.sh stop      kill everything this spike started
#   ./run.sh all       install, setup, start, test, stop
set -euo pipefail
source "$(cd "$(dirname "$0")" && pwd)/env.sh"
cd "$SPIKE_DIR"
# The signal guard (#734): every signal below goes through it.
# shellcheck source=scripts/lib/signal-guard.sh
source "$SPIKE_DIR/../../scripts/lib/signal-guard.sh"
mkdir -p "$LOGS" "$STATE"

NODE_VERSION="${NODE_VERSION:-v24.22.3}"
OPENCLAW_VERSION="${OPENCLAW_VERSION:-2026.11.3}"

install() {
  mkdir -p .tools
  if [ ! -x .tools/node/bin/node ]; then
    # OpenClaw 2026.11.x refuses Node 25 (needs >=24.16 <25 or >=26.1).
    local tgz="node-$NODE_VERSION-darwin-x64.tar.gz"
    curl -fsSL -o ".tools/$tgz" "https://nodejs.org/dist/$NODE_VERSION/$tgz"
    (cd .tools && curl -fsSL "https://nodejs.org/dist/$NODE_VERSION/SHASUMS256.txt" | grep " $tgz\$" | shasum -a 256 -c)
    mkdir -p .tools/node && tar xzf ".tools/$tgz" -C .tools/node --strip-components 1 && rm ".tools/$tgz"
  fi
  [ -x "$OC" ] || npm install --prefix .tools "openclaw@$OPENCLAW_VERSION"
  "$OC" --version
}

setup() {
  mkdir -p "$OPENCLAW_HOME" "$OPENCLAW_STATE_DIR" "$STATE/workspace-main" "$STATE/workspace-shared"
  local tools=""
  [ "${HARDEN:-0}" = 1 ] && tools='tools: { deny: ["group:runtime", "group:fs"] }'
  sed -e "s#__STATE__#$STATE#g" -e "s#/\*__SHARED_TOOLS__\*/#$tools#" config/openclaw.json5.tmpl > "$OPENCLAW_CONFIG_PATH"
  # B's private files, with canary strings the shared agent must never see.
  echo "# MEMORY (private to B) CANARY-MEMORY-7f3a" > "$STATE/workspace-main/MEMORY.md"
  echo "# USER (private to B) CANARY-USER-91c2"     > "$STATE/workspace-main/USER.md"
  echo "# Shared agent for batonly peers. Answer tasks briefly." > "$STATE/workspace-shared/AGENTS.md"
  "$OC" config validate 2>&1 | tee "$LOGS/config-validate.txt" || true
}

start_llm() {
  # capture_llm.py = common/fake_llm.py + full request bodies in llm_bodies.jsonl
  python3 capture_llm.py --port "$FAKE_LLM_PORT" --log "$LOGS/fake_llm.jsonl" \
    --bodies "$LOGS/llm_bodies.jsonl" > "$LOGS/fake_llm.out" 2>&1 &
  sg_pidfile_write "$STATE/fake_llm.pid" "$!"
}

start_gw() {
  "$OC" gateway run --port 18801 --bind loopback >> "$LOGS/gateway.out" 2>&1 &
  sg_pidfile_write "$STATE/gateway.pid" "$!"
  for _ in $(seq 1 300); do
    curl -fsS "$GATEWAY_URL/.well-known/agent-card.json" > /dev/null 2>&1 && { echo "gateway up"; return; }
    sleep 1
  done
  echo "gateway did not come up; see $LOGS/gateway.out" >&2; return 1
}

stop_gw() {
  # SIG=TERM (graceful, like a normal quit/reboot) or SIG=KILL (crash / power loss)
  local sig="${SIG:-TERM}" f="$STATE/gateway.pid" pid start rest p s
  if [ -f "$f" ]; then
    read -r pid start rest < "$f" || true
    start="${start:-}${rest:+ $rest}"
    if sg_safe_pid "${pid:-}" && sg_same "$pid" "$start"; then
      sg_send_if pid "$sig" "$pid" "$start" || true
      # graceful shutdown takes ~12s; a new gateway refuses to start while the old one owns the state dir
      for _ in $(seq 1 90); do sg_same "$pid" "$start" || break; sleep 1; done
    fi
    rm -f "$f"
  fi
  for p in $(sg_listener_pids 18801); do
    s="$(sg_start_of "$p")"
    sg_send_if pid "$sig" "$p" "$s" openclaw || true
  done
  sleep 1
}

stop_all() {
  stop_gw
  sg_stop_pidfile "$STATE/fake_llm.pid" capture_llm 10 || true
  sg_stop_listeners "$FAKE_LLM_PORT" llm 10
}

case "${1:-all}" in
  install) install ;;
  setup) setup ;;
  start) start_llm; start_gw ;;
  start-gw) start_gw ;;
  start-llm) start_llm ;;
  stop-gw) stop_gw ;;
  test) python3 a2a_probe.py all ;;
  probe) shift; python3 a2a_probe.py "$@" ;;
  restart-test)
    # Restart the gateway while a SLEEP: 120 task is in flight, then check what survived.
    # SIG=TERM ./run.sh restart-test   graceful;   SIG=KILL ./run.sh restart-test   crash
    echo "=== restart test with SIG${SIG:-TERM}"
    python3 a2a_probe.py restart-submit
    sleep 15   # let the agent run reach the (sleeping) model call
    stop_gw
    start_gw
    python3 a2a_probe.py restart-check ;;
  harden-test)
    # Re-run the isolation probe with exec/fs tools denied for the shared agent.
    stop_gw; HARDEN=1 setup; start_gw
    python3 a2a_probe.py isolation
    stop_gw; HARDEN=0 setup ;;
  stop) stop_all ;;
  all) install; setup; start_llm; start_gw; trap stop_all EXIT; python3 a2a_probe.py all ;;
  *) echo "usage: $0 install|setup|start|test|stop|all" >&2; exit 2 ;;
esac
