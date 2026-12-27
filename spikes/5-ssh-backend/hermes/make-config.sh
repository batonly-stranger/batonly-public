#!/usr/bin/env bash
# Write Hermes configs under $HERMES_HOME (run via ./with-env).
#   default profile -> terminal.backend local (B's own agent)
#   profile "shared" -> terminal.backend ssh  (A's sandbox at 127.0.0.1:18820)
# Usage: make-config.sh [default-backend] [shared-backend]   (local|ssh)
set -euo pipefail
DEF=${1:-local}; SHR=${2:-ssh}

terminal_block() {
  if [ "$1" = ssh ]; then cat <<EOF
terminal:
  backend: ssh
  ssh_host: 127.0.0.1
  ssh_user: sandbox
  ssh_port: 18820
  ssh_key: $SPIKE5/.state/id_ed25519
  cwd: /home/sandbox/work
EOF
  else cat <<EOF
terminal:
  backend: local
  cwd: $SPIKE5/.state/hermes-local-cwd
EOF
  fi
}

write_cfg() { # dir backend api_port api_key
  mkdir -p "$1"
  { cat <<EOF
model:
  provider: custom
  base_url: http://127.0.0.1:18104/v1
  api_key: fake
  default: fake-model
  context_length: 128000
approvals:
  mode: off
EOF
    terminal_block "$2"; } > "$1/config.yaml"
  printf 'API_SERVER_ENABLED=true\nAPI_SERVER_HOST=127.0.0.1\nAPI_SERVER_PORT=%s\nAPI_SERVER_KEY=%s\n' "$3" "$4" > "$1/.env"
}

mkdir -p "$SPIKE5/.state/hermes-local-cwd"
write_cfg "$HERMES_HOME" "$DEF" 18822 spike5-default-key
write_cfg "$HERMES_HOME/profiles/shared" "$SHR" 18823 spike5-shared-key
echo "hermes: default=$DEF shared=$SHR"
