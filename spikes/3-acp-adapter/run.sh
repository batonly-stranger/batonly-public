#!/usr/bin/env bash
# Reproduce spike #3 (ACP adapter). Usage: ./run.sh <step> [...]
#   install            isolated installs into .tools/ (npm adapters + Goose release binary)
#   fake-llm-start     start spikes/common/fake_llm.py on 127.0.0.1:18103
#   stop               stop the fake LLM / capture gateway started here
#   claude-init|claude-list|claude-permission|claude-reject|claude-cancel|claude-cancel-pending
#   claude-mode2-dead  ANTHROPIC_BASE_URL -> closed port 18819 (routing proof; ~3 min of retries)
#   claude-mode2-providers | claude-mode2-env   providers/set vs env, against capture_gateway.py on 18811
#   goose-list|goose-reject|goose-cancel-llm|goose-cancel-tool|goose-mode2
#   codex-init         codex-acp against the fake LLM (no login), "RUN: ls -A"
#   codex-prompt|codex-permission|codex-reject|codex-cancel-llm|codex-cancel-tool|codex-cancel-pending
#   codex-mode2-fake   providers/set (providerId openai) -> fake LLM on 18104; config base_url left at a dead port
#   codex-fail         model endpoint answers HTTP $FAIL_STATUS (default 500; F5: how a failed call is reported)
#   gemini-init        gemini --acp: initialize only (no login, no prompt)
# Claude steps use the machine's existing Claude Code login (approved for this spike only).
set -euo pipefail
cd "$(dirname "$0")"
SPIKE="$PWD"
# The signal guard (#734): every signal below goes through it.
# shellcheck source=scripts/lib/signal-guard.sh
source "$SPIKE/../../scripts/lib/signal-guard.sh"
mkdir -p .tools .state logs
CLIENT=(python3 "$SPIKE/acp_client.py")
CLAUDE_ACP="$SPIKE/.tools/node_modules/.bin/claude-agent-acp"
# Use the current Claude Code binary; /usr/local/bin/claude on the test machine was a stale 2.1.76
# cask whose `auth status` hung, so session/new never returned.
export CLAUDE_CODE_EXECUTABLE="${CLAUDE_CODE_EXECUTABLE:-$HOME/.local/bin/claude}"
# Do not load B's ~/.claude settings, hooks and plugins into a shared session.
CLAUDE_META='{"claudeCode":{"options":{"settingSources":[]}}}'
CW="$SPIKE/.state/claude-work"; GW="$SPIKE/.state/goose-work"; XW="$SPIKE/.state/codex-work"

goose_env() {
  export HOME="$SPIKE/.state/goose-home"
  export XDG_CONFIG_HOME="$HOME/.config" XDG_DATA_HOME="$HOME/.local/share" XDG_STATE_HOME="$HOME/.local/state" XDG_CACHE_HOME="$HOME/.cache"
  export GOOSE_DISABLE_KEYRING=1 GOOSE_TELEMETRY_ENABLED=false
  export GOOSE_PROVIDER=openai OPENAI_HOST="${OPENAI_HOST:-http://127.0.0.1:18103}" OPENAI_API_KEY=fake-key GOOSE_MODEL=fake-model
  export GOOSE_MODE="${GOOSE_MODE:-approve}"
  mkdir -p "$HOME" "$GW"; echo a > "$GW/alpha.txt"
}

codex_env() {
  mkdir -p "$XW" .state/codex-home; cp codex-config.toml .state/codex-home/config.toml; echo a > "$XW/alpha.txt"
  export CODEX_HOME="$SPIKE/.state/codex-home" FAKE_LLM_KEY=fake NO_BROWSER=1
}
codex() {  # codex <log> <client args...>
  local log=$1; shift; codex_env
  "${CLIENT[@]}" --cwd "$XW" --log "logs/$log.jsonl" --timeout 120 "$@" -- .tools/node_modules/.bin/codex-acp
}
# Codex's sandbox blocks writes in read-only mode without asking. It asks only when the
# model requests escalation, so the fake LLM adds these arguments to its exec_command call.
ESCALATE='ARGS: {"sandbox_permissions": "require_escalated", "justification": "Write a file?"}'
# F6 / Mode 3: mcp_shell.py stands in for the remote-exec MCP shim, passed in session/new.mcpServers.
mcp_json() { echo "{\"name\":\"remote\",\"command\":\"python3\",\"args\":[\"$SPIKE/mcp_shell.py\",\"--log\",\"$SPIKE/logs/$1.jsonl\"]}"; }
M3_TEXT="RUN: uname -a > owner-side.txt; echo built-in shell ran"

claude() {  # claude <log> <client args...>
  local log=$1; shift
  mkdir -p "$CW"; echo a > "$CW/alpha.txt"; echo b > "$CW/beta.md"
  "${CLIENT[@]}" --cwd "$CW" --log "logs/$log.jsonl" --mode default --session-meta "$CLAUDE_META" "$@" -- "$CLAUDE_ACP"
}

capture_start() { python3 capture_gateway.py --port 18811 --log "logs/$1.jsonl" >/dev/null 2>&1 & sg_pidfile_write .state/capture.pid "$!"; sleep 1; }
capture_stop() { sg_stop_pidfile .state/capture.pid capture_gateway 5 || true; }

step=${1:-}; shift || true
case "$step" in
  install)
    [ -f .tools/package.json ] || echo '{"name":"acp-spike-tools","private":true}' > .tools/package.json
    npm install --prefix .tools @agentclientprotocol/claude-agent-acp@0.106.0 @agentclientprotocol/codex-acp@2.6.0 @openai/codex@0.167.1
    mkdir -p .tools/goose && (cd .tools/goose && gh release download v1.59.0 --repo block/goose --clobber \
      -p 'goose-x86_64-apple-darwin.tar.bz2' && tar xjf goose-x86_64-apple-darwin.tar.bz2) ;;
  fake-llm-start)
    python3 ../common/fake_llm.py --port 18103 --log logs/fake_llm.jsonl --dump-dir .state/dumps >logs/fake_llm.out 2>&1 & sg_pidfile_write .state/fake_llm.pid "$!" ;;
  stop)
    for p in .state/fake_llm.pid .state/capture.pid .state/goose-serve.pid; do sg_stop_pidfile "$p" "" 5 || true; done; true ;;
  claude-init) claude claude-init --scenario init ;;
  claude-list) claude claude-list --scenario list ;;
  claude-permission) rm -f "$CW/hello.txt"; claude claude-permission --scenario permission --permission allow --permission-delay 3 ;;
  claude-reject) claude claude-reject --scenario permission --permission reject \
      --text "Create a file named rejected.txt containing the word no. If you are not allowed, just say so and stop." ;;
  claude-cancel) claude claude-cancel --scenario cancel --cancel-after 6 \
      --text "Without using any tools, write a 1500-word short story about a lighthouse keeper." ;;
  claude-cancel-pending) claude claude-cancel-pending --scenario permission --permission-delay 60 --cancel-after 15 \
      --text "Create a file named pending.txt containing the word wait" ;;
  claude-mode2-dead) ANTHROPIC_BASE_URL=http://127.0.0.1:18819 claude claude-mode2-dead --scenario prompt --text "Say hi" --timeout 240 ;;
  claude-mode2-providers) capture_start capture-claude-providers
      claude claude-mode2-providers --scenario prompt --text "Say hi" --provider-base-url http://127.0.0.1:18811 || true; capture_stop ;;
  claude-mode2-env) capture_start capture-claude-env
      ANTHROPIC_BASE_URL=http://127.0.0.1:18811 claude claude-mode2-env --scenario prompt --text "Say hi" || true; capture_stop ;;
  goose-list) goose_env; "${CLIENT[@]}" --cwd "$GW" --log logs/goose-list.jsonl --scenario prompt --text "RUN: ls -A" -- .tools/goose/goose acp ;;
  goose-reject) goose_env; "${CLIENT[@]}" --cwd "$GW" --log logs/goose-reject.jsonl --scenario prompt --permission reject \
      --text "RUN: touch rejected.txt" -- .tools/goose/goose acp; ls "$GW" ;;
  goose-cancel-llm) goose_env; "${CLIENT[@]}" --cwd "$GW" --log logs/goose-cancel-llm.jsonl --scenario cancel --cancel-after 3 \
      --text "SLEEP: 20" -- .tools/goose/goose acp ;;
  goose-cancel-tool) GOOSE_MODE=auto; goose_env; "${CLIENT[@]}" --cwd "$GW" --log logs/goose-cancel-tool.jsonl --scenario cancel \
      --cancel-after 4 --text "RUN: sleep 25 && echo done > after.txt" -- .tools/goose/goose acp ;;
  goose-mode2) OPENAI_HOST=http://127.0.0.1:18819; goose_env; "${CLIENT[@]}" --cwd "$GW" --log logs/goose-mode2-dead.jsonl \
      --scenario prompt --text "hello" --timeout 120 -- .tools/goose/goose acp ;;
  goose-serve-start) goose_env; export GOOSE_SERVER__SECRET_KEY="$(python3 -c "import secrets;print(secrets.token_hex(16))")"
      printf %s "$GOOSE_SERVER__SECRET_KEY" > "$SPIKE/.state/goose-serve.key"; .tools/goose/goose serve --host 127.0.0.1 --port 18812 >logs/goose-serve.out 2>&1 &
      sg_pidfile_write "$SPIKE/.state/goose-serve.pid" "$!" ;;
  codex-exec) mkdir -p "$XW" .state/codex-home; cp codex-config.toml .state/codex-home/config.toml
      CODEX_HOME="$SPIKE/.state/codex-home" FAKE_LLM_KEY=fake perl -e 'alarm 40; exec @ARGV' \
      .tools/node_modules/.bin/codex exec --skip-git-repo-check -C "$XW" "say hi" </dev/null ;;
  codex-mode2-providers) mkdir -p "$XW" .state/codex-home; cp codex-config.toml .state/codex-home/config.toml; capture_start capture-codex-providers
      CODEX_HOME="$SPIKE/.state/codex-home" NO_BROWSER=1 "${CLIENT[@]}" --cwd "$XW" --log logs/codex-mode2-providers.jsonl \
      --scenario prompt --text "hello" --timeout 120 --provider-id openai --provider-api-type openai --provider-base-url http://127.0.0.1:18811/v1 \
      -- .tools/node_modules/.bin/codex-acp || true; capture_stop ;;
  codex-init) mkdir -p "$XW" .state/codex-home; cp codex-config.toml .state/codex-home/config.toml
      CODEX_HOME="$SPIKE/.state/codex-home" FAKE_LLM_KEY=fake NO_BROWSER=1 "${CLIENT[@]}" --cwd "$XW" \
      --log logs/codex-init.jsonl --scenario prompt --text "RUN: ls -A" "$@" -- .tools/node_modules/.bin/codex-acp ;;
  codex-prompt) codex codex-prompt --scenario prompt --text "hello codex" "$@" ;;
  codex-permission) rm -f "$XW/hello.txt"; codex codex-permission --scenario prompt --mode read-only --permission-delay 3 \
      --text "RUN: echo hi > hello.txt
$ESCALATE"; ls "$XW" ;;
  codex-reject) rm -f "$XW/rejected.txt"; codex codex-reject --scenario prompt --mode read-only --permission reject \
      --text "RUN: touch rejected.txt
$ESCALATE"; ls "$XW" ;;
  codex-cancel-llm) codex codex-cancel-llm --scenario cancel --cancel-after 3 --text "SLEEP: 20" ;;
  codex-cancel-tool) rm -f "$XW/after.txt"; codex codex-cancel-tool --scenario cancel --cancel-after 4 \
      --text "RUN: sleep 25 && echo done > after.txt"; sleep 25; ls "$XW"; pgrep -fl "sleep 25" || echo "no sleep 25 left" ;;
  codex-cancel-pending) codex codex-cancel-pending --scenario prompt --mode read-only --permission-delay 60 --cancel-after 5 \
      --text "RUN: touch pending.txt
$ESCALATE"; ls "$XW" ;;
  codex-mode2-fake) # config.toml's base_url points at a closed port, so only providers/set can make this work
      python3 ../common/fake_llm.py --port 18104 --log logs/fake_llm_18104.jsonl >/dev/null 2>&1 & sg_pidfile_write .state/fake_llm2.pid "$!"; sleep 1
      codex_env; sed -i '' 's|127.0.0.1:18103|127.0.0.1:18819|' .state/codex-home/config.toml
      "${CLIENT[@]}" --cwd "$XW" --log logs/codex-mode2-fake.jsonl --timeout 120 --scenario prompt --text "RUN: ls -A" \
      --provider-id openai --provider-api-type openai --provider-base-url http://127.0.0.1:18104/v1 \
      -- .tools/node_modules/.bin/codex-acp || true
      sg_stop_pidfile .state/fake_llm2.pid fake_llm 5 || true; tail -2 logs/fake_llm_18104.jsonl ;;
  codex-fail) python3 ../common/fake_llm.py --port 18104 --fail-responses "${FAIL_STATUS:-500}" --log logs/fake_llm_18104.jsonl >/dev/null 2>&1 &
      sg_pidfile_write .state/fake_llm2.pid "$!"; sleep 1; codex_env; sed -i '' 's|127.0.0.1:18103|127.0.0.1:18104|' .state/codex-home/config.toml
      "${CLIENT[@]}" --cwd "$XW" --log logs/codex-fail.jsonl --timeout 200 --scenario prompt --text "hello" \
      -- .tools/node_modules/.bin/codex-acp || true; sg_stop_pidfile .state/fake_llm2.pid fake_llm 5 || true ;;
  codex-mode3) # built-in tools off (codex-mode3.toml), remote-exec MCP on
      codex_env; cat codex-mode3.toml >> .state/codex-home/config.toml
      rm -f "$XW/owner-side.txt" "logs/mcp-codex.jsonl"
      "${CLIENT[@]}" --cwd "$XW" --log logs/codex-mode3.jsonl --timeout 120 --scenario prompt --mode workspace-write \
      --mcp-server "$(mcp_json mcp-codex)" --text "$M3_TEXT" -- .tools/node_modules/.bin/codex-acp
      ls "$XW"; cat logs/mcp-codex.jsonl; tail -1 logs/fake_llm.jsonl | cut -c1-400 ;;
  claude-mode3) # tools: [] turns off every built-in tool; emitRawSDKMessages shows the tool list from the SDK init message
      rm -f "$CW/owner-side.txt" "$SPIKE/logs/mcp-claude.jsonl"
      claude claude-mode3 --scenario prompt --mcp-server "$(mcp_json mcp-claude)" \
      --session-meta '{"claudeCode":{"options":{"settingSources":[],"tools":[]},"emitRawSDKMessages":[{"type":"system","subtype":"init"}]}}' \
      --text "Run the shell command \`uname -a > owner-side.txt\` and reply with only the tool's output."
      ls "$CW"; cat "$SPIKE/logs/mcp-claude.jsonl" ;;
  goose-mode3) # GOOSE_M3_CONFIG=1 writes a config.yaml that disables the built-in developer extension
      goose_env; mkdir -p "$XDG_CONFIG_HOME/goose"; rm -f "$GW/owner-side.txt" "$SPIKE/logs/mcp-goose.jsonl"
      if [ -n "${GOOSE_M3_CONFIG:-}" ]; then cp "$SPIKE/goose-mode3.yaml" "$XDG_CONFIG_HOME/goose/config.yaml"
      else rm -f "$XDG_CONFIG_HOME/goose/config.yaml"; fi
      "${CLIENT[@]}" --cwd "$GW" --log logs/goose-mode3.jsonl --scenario prompt --mcp-server "$(mcp_json mcp-goose)" \
      --text "$M3_TEXT" -- .tools/goose/goose acp
      ls "$GW"; cat "$SPIKE/logs/mcp-goose.jsonl"; tail -2 "$SPIKE/logs/fake_llm.jsonl" | cut -c1-500 ;;
  gemini-init) mkdir -p .state/gemini-work; "${CLIENT[@]}" --cwd .state/gemini-work --log logs/gemini-init.jsonl \
      --scenario init-only --timeout 30 -- /usr/local/bin/gemini --acp ;;
  *) sed -n '2,19p' "$0"; exit 1 ;;
esac
