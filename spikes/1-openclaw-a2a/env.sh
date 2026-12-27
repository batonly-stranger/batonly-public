# Source me. Isolates OpenClaw from the user's global install and ~/.openclaw.
SPIKE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
export SPIKE_DIR
export STATE="$SPIKE_DIR/.state"
export LOGS="$SPIKE_DIR/logs"
export PATH="$SPIKE_DIR/.tools/node/bin:$PATH"
export OC="$SPIKE_DIR/.tools/node_modules/.bin/openclaw"

# Every OpenClaw path default goes under .state/
export OPENCLAW_HOME="$STATE/home"
export OPENCLAW_STATE_DIR="$STATE/openclaw"
export OPENCLAW_CONFIG_PATH="$STATE/openclaw/openclaw.json"
export OPENCLAW_DISABLE_BONJOUR=1

# Throwaway local secrets (loopback-only spike; not real credentials)
export SPIKE_GATEWAY_TOKEN="spike-gateway-token-0123456789abcdef"
export SPIKE_FAKE_LLM_KEY="sk-fake-not-a-real-key"
export A2A_ALICE_TOKEN="alice-0b6f1c7e9d2a4f58b3e1"
export A2A_CAROL_TOKEN="carol-7c2e5a9f1b3d4e60a8c2"

export GATEWAY_URL="http://127.0.0.1:18801"
export FAKE_LLM_PORT=18101
