# Source me: isolated env for spike 5 (never touches ~/.openclaw, ~/.hermes, ~/.ssh).
SPIKE5="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
export SPIKE5
export PATH="$SPIKE5/bin:$SPIKE5/.tools/node-v24.16.0-darwin-x64/bin:$SPIKE5/.tools/node_modules/.bin:$SPIKE5/.tools/hermes-venv/bin:$PATH"
# OpenClaw: alternate state + config
export OPENCLAW_STATE_DIR="$SPIKE5/.state/openclaw"
export OPENCLAW_CONFIG_PATH="$SPIKE5/.state/openclaw/openclaw.json"
# Hermes: alternate home
export HERMES_HOME="$SPIKE5/.state/hermes"
# A "canary" secret on B's machine: does it leak into A's sandbox?
export SPIKE5_CANARY_SECRET="b-private-canary-123"
mkdir -p "$SPIKE5/logs" "$OPENCLAW_STATE_DIR" "$HERMES_HOME"
# ssh_config used by the shim in bin/ssh
cat > "$SPIKE5/.state/ssh_config" <<EOF
Host *
  UserKnownHostsFile $SPIKE5/.state/known_hosts
  StrictHostKeyChecking yes
  IdentitiesOnly yes
  IdentityAgent none
  LogLevel ERROR
EOF
